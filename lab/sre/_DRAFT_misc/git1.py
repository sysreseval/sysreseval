"""Git 1: a repository of one's own: commits, history, undoing, branches and rewriting.

Five machines on ``lan``, on the Debian 13 base image, one per part, each with repositories of its own in ``/root``:

- ``laptop`` (part 1): the identity and the default branch; ``~/station``, a directory to turn into a repository
  with its ignore rules and two commits; ``~/converter``, a repository whose file holds two changes, one to commit;
- ``history`` (part 2): ``~/inventory``, about sixty commits by four people: the commit that set a value, the one that
  deleted a file, a count and a code word (typed), a bug to find with ``git bisect run`` across commits that cannot be
  tested;
- ``undo`` (part 3): five repositories, one accident each: a commit to amend, an index to sort out, a published commit
  to revert, commits lost by ``git reset --hard``, an urgent fix with unfinished work in the tree;
- ``merge`` (part 4): a merge commit where git would fast-forward, a conflict in two files, a fix to bring to a release
  branch; and ``~/garden`` for the bonus (a second working tree);
- ``rewrite`` (part 5): a branch to rebase, a series of seven commits to turn into three.

Points: 12 + 14 + 14 + 14 + 12 = 66, bonus 4.

Each instance draws (rule 16) the identity, the people and their domain, the dates and the contents (so the ids of the
commits differ from one project to the next), what is to be ignored, the places of the commits to find, the count, the
code word, the values of the settings, the names of the branches and of the releases.  Fixed: the names of the machines
and of the repositories.

The repositories are described here with ``lib/git_repo.py`` (their ids are computed on the host) and built at start by
``lib/git_probe.py``.  The grading reads the result, never the commands that were typed: the tool gives the refs, the
commits, the files and the working trees, and writes nothing in the repositories; the ignore rules are tried in a clone,
on names that are not in the question.  A state ``solve_partN`` puts the repositories of its part back as they were
given, then runs the scripts of ``SOLUTIONS``, the very ones the solutions of the questions show; ``final`` does every
part and fills the form.  On each machine the command ``restart-exercise NAME`` puts one repository back as it was given.
"""
import base64
import random
import secrets
from dataclasses import dataclass
from ipaddress import IPv4Network
from types import SimpleNamespace
from typing import Dict, List

from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from git_repo import (
    EXECUTABLE,
    TOOL_PATH,
    Person,
    Repo,
    Writer,
    account_request,
    changed,
    ignored_names,
    install_exercises,
    install_git_tool,
    plain_directory,
    play_request,
    played,
    read_machine,
    repo_request,
    repository,
    restart_exercises,
    same_text,
)
from ips import random_ipv4networks, random_ipv4s
from net_config import set_ip_forward, set_net_config_entry
from sysadmin import norm

default_language = "en"
tr = make_tr(default_language)

title = tr("Git 1: commits, history, undoing, branches and rewriting")
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 300
eval_before_exit = True

IMAGE = sre_docker_image("base13")
MACHINES = ("laptop", "history", "undo", "merge", "rewrite")
HOME = "/root"

# ---------------------------------------------------------------------------
# what the instances draw (the examples of the course are in none of these lists)
# ---------------------------------------------------------------------------
NAMES = ("Ada Brandt", "Boris Klein", "Carla Ruiz", "Dario Conti", "Elif Demir", "Farid Nasri", "Greta Holm",
         "Hugo Perrin", "Ines Costa", "Jonas Weber", "Keiko Mori", "Lena Fischer")
DOMAINS = ("northwind.example", "meridian.example", "bluefin.example", "oakridge.example", "sunfield.example")
WORDS = ("amber", "anchor", "aspen", "basalt", "beacon", "birch", "canyon", "cedar", "comet", "coral", "delta", "ember",
         "falcon", "fjord", "garnet", "glacier", "harbor", "heron", "indigo", "jasper", "juniper", "kestrel", "lagoon",
         "lantern", "maple", "marble", "meadow", "nebula", "nimbus", "orchid", "pebble", "quartz", "raven", "saffron")
IGNORED_EXTS = ("raw", "tmp", "trace", "part", "dump")
OUTPUT_DIRS = ("build", "output", "target", "dist", "public")
CONSTANTS = (("MILE", "1.690", "1.609"), ("INCH", "2.450", "2.540"), ("POUND", "0.435", "0.454"),
             ("GALLON", "3.875", "3.785"), ("ACRE", "0.450", "0.405"))
SETTING_KEYS = ("retries", "timeout", "page_size", "max_rows", "refresh")
RECIPIENTS = ("landlord", "library", "insurance", "bank", "town hall")
ATTACHMENTS = ("receipt", "contract", "timetable", "inventory", "estimate")
INDEX_FILES = ("web.conf", "mail.conf", "cache.conf")
TOPICS = ("gallery", "calendar", "booking", "newsletter", "sitemap")
BLOG_BRANCHES = ("new-theme", "archive-page", "search-box", "dark-mode", "short-links")
SERVICE_BRANCHES = ("health-check", "slow-clients", "long-requests", "patience", "warm-up")
REWRITE_BRANCHES = ("map-legend", "zoom-levels", "scale-bar", "north-arrow", "contours")
GARDEN_BRANCHES = ("winter-plan", "greenhouse", "rain-tank", "hedges", "compost")
OPTIONS = ("strict", "verbose", "quiet", "sorted", "compact")

# the names the questions give (the evaluation looks for them)
TAG_SETTING, TAG_REMOVAL, TAG_BUG = "found-setting", "found-removal", "found-bug"
STATION_COMMITS = ("Add the station program", "Add the settings and the reference sample")
CONVERTER_MESSAGE = "Fix the conversion factor"
SITE_MESSAGE = "Fix the phone number"
GARDEN_MESSAGE = "Fix the watering limit"
RESCUED = "rescued"
HOTFIX_BRANCH, HOTFIX_DIR = "hotfix", f"{HOME}/garden-hotfix"
DELETED_FILE = "docs/handover.txt"
STUDENT = Person("Student", "student@lab.example")
UNPUBLISHED_URL = "git@git.{domain}:{name}.git"


@dataclass(slots=True)
class Data(Data0):
    seed: int
    domain: str
    team: List[str]                 # the four people of the given histories
    person_name: str                # the identity asked for on laptop
    ignored_ext: str
    output_dir: str
    constant: List[str]             # name, wrong value, right value
    releases: List[str]
    setting_key: str
    setting_value: int
    counted_author: str
    code_word: str
    recipient: str
    attachment: str
    index_roles: List[str]          # the file to leave staged, the one to unstage, the one to put back
    lost_chapters: int
    topic: str
    phone: str
    blog_branch: str
    service_branch: str
    port: int
    timeout: int
    release_branch: str
    loan_days: int
    garden_branch: str
    watering_limit: int
    rewrite_branch: str
    option: str

    @classmethod
    def generate(cls):
        rnd = random.Random(secrets.randbits(64))
        people = rnd.sample(NAMES, 5)
        major = rnd.randint(1, 4)
        minors = sorted(rnd.sample(range(1, 9), 3))
        data = cls(
            seed=rnd.randrange(1, 10 ** 9),
            domain=rnd.choice(DOMAINS),
            team=people[:4],
            person_name=people[4],
            ignored_ext=rnd.choice(IGNORED_EXTS),
            output_dir=rnd.choice(OUTPUT_DIRS),
            constant=list(rnd.choice(CONSTANTS)),
            releases=[f"v{major}.{m}" for m in minors],
            setting_key=rnd.choice(SETTING_KEYS),
            setting_value=rnd.randint(21, 89),
            counted_author=rnd.choice(people[:4]),
            code_word=f"{rnd.choice(WORDS)}-{rnd.randint(100, 999)}",
            recipient=rnd.choice(RECIPIENTS),
            attachment=rnd.choice(ATTACHMENTS),
            index_roles=rnd.sample(INDEX_FILES, 3),
            lost_chapters=rnd.randint(2, 4),
            topic=rnd.choice(TOPICS),
            phone="555-" + "".join(str(x) for x in rnd.sample(range(1, 10), 4)),
            blog_branch=rnd.choice(BLOG_BRANCHES),
            service_branch=rnd.choice(SERVICE_BRANCHES),
            port=rnd.randint(8100, 8990),
            timeout=rnd.randint(41, 95),
            release_branch=f"release-{rnd.randint(5, 9)}.{rnd.randint(1, 9)}",
            loan_days=rnd.randint(15, 28),
            garden_branch=rnd.choice(GARDEN_BRANCHES),
            watering_limit=rnd.randint(31, 58),
            rewrite_branch=rnd.choice(REWRITE_BRANCHES),
            option=rnd.choice(OPTIONS),
        )
        data.nets.lan = random_ipv4networks(24, from_network=IPv4Network("172.16.0.0/12"))[0]
        for name, interface in zip(MACHINES, random_ipv4s(data.nets.lan, len(MACHINES))):
            setattr(data.ips, name, interface)
        return data


def _rnd(d, salt: str) -> random.Random:
    return random.Random(f"{d.seed}:{salt}")


def _person(name: str, domain: str) -> Person:
    return Person(name, f"{name.lower().replace(' ', '.')}@{domain}")


def identity(d) -> Person:
    """The person part 1 asks to configure."""
    return _person(d.person_name, d.domain)


def _writer(d, salt: str) -> Writer:
    """Commits by the people of the team."""
    return Writer(_rnd(d, salt), [_person(name, d.domain) for name in d.team])


# ---------------------------------------------------------------------------
# part 1: ~/station (files only) and ~/converter
# ---------------------------------------------------------------------------
STATION, CONVERTER = f"{HOME}/station", f"{HOME}/converter"
STATION_PROGRAM = '''#!/usr/bin/env python3
"""station: the mean of the temperatures of a sample file, one number per line."""
import sys


def mean(path):
    with open(path) as f:
        values = [float(line) for line in f if line.strip()]
    return sum(values) / len(values)


if __name__ == "__main__":
    print(f"{mean(sys.argv[1]):.1f}")
'''


def reference_sample(d) -> str:
    return f"samples/reference.{d.ignored_ext}"


def station_files(d) -> Dict[str, object]:
    rnd = _rnd(d, "station")

    def sample():
        return "".join(f"{rnd.uniform(-5, 30):.1f}\n" for _ in range(12))

    return {
        "README.md": f"# Weather station\n\nMeasurements of the {rnd.choice(WORDS)} station.\n",
        "station.py": (EXECUTABLE, STATION_PROGRAM),
        "settings.ini": f"[station]\naltitude = {rnd.randint(10, 900)}\n",
        reference_sample(d): sample(),
        f"samples/today.{d.ignored_ext}": sample(),
        f"debug.{d.ignored_ext}": f"started {rnd.randint(1000, 9999)}\n",
        f"{d.output_dir}/report.html": f"<p>{rnd.randint(100, 999)} measurements</p>\n",
        f"{d.output_dir}/cache/index": f"{rnd.randint(1000, 9999)}\n",
    }


def station(d):
    return SimpleNamespace(files=station_files(d), spec=plain_directory(STATION, station_files(d)))


def station_first_files() -> set:
    return {".gitignore", "README.md", "station.py"}


def station_second_files(d) -> set:
    return {"settings.ini", reference_sample(d)}


def ignore_names(d):
    """(names the rules must ignore, names they must not, a sample beside the reference)."""
    ext, out = d.ignored_ext, d.output_dir
    ignored = [f"other.{ext}", f"samples/deep/x.{ext}", f"{out}/page.html", f"{out}/a/b.txt", f"tools/{out}/c.o"]
    kept = ["notes.txt", f"{ext}.txt", f"{out}.txt", f"re{out}.py", "samples/list.csv", f"docs/{ext}/page.md"]
    return ignored, kept, f"samples/second.{ext}"


CONVERTER_BASE = '''#!/usr/bin/env python3
"""convert: from the units of the user to the metric system."""
import sys

{name} = {factor}
ZERO = 0


def convert(value):
    """The value in the metric system."""
    return value * {name}


def read(words):
    """The numbers of the command line."""
    values = []
    for word in words:
        if word.replace(".", "", 1).isdigit():
            values.append(float(word))
    return values


def main():
    for value in read(sys.argv[1:]):
        if value > ZERO:
            print(f"{{value}} -> {{convert(value):.3f}}")
'''
CONVERTER_UNFINISHED = '''

def table(first, last):
    """A conversion table (to be finished)."""
    for value in range(first, last):
        print(value, "TODO")
'''
CONVERTER_END = '''

if __name__ == "__main__":
    main()
'''


def converter(d):
    name, wrong, right = d.constant
    w = _writer(d, "converter")
    base = CONVERTER_BASE.format(name=name, factor=wrong) + CONVERTER_END
    w.commit("Add the converter", {"convert.py": (EXECUTABLE, base)})
    tip = w.commit("Say how to use it", {"README.md": f"# convert\n\nExample: `./convert.py {w.rnd.randint(2, 90)}`\n"})
    fixed = CONVERTER_BASE.format(name=name, factor=right) + CONVERTER_END
    both = CONVERTER_BASE.format(name=name, factor=right) + CONVERTER_UNFINISHED + CONVERTER_END
    return SimpleNamespace(history=w.history, tip=tip, fixed=fixed, both=both,
                           spec=repository(CONVERTER, w.history, files={"convert.py": (EXECUTABLE, both)}))


# ---------------------------------------------------------------------------
# part 2: ~/inventory
# ---------------------------------------------------------------------------
INVENTORY = f"{HOME}/inventory"
STOCK_HEAD = '''#!/usr/bin/env python3
"""stock: {summary}"""
import sys


def rows():
    with open("stock.csv") as f:
        lines = f.read().splitlines()
{reading}


def total():
    result = 0
    for name, quantity, price in rows():
{adding}
    return result
'''
STOCK_COMMANDS = {
    "names": '''

def names():
    return " ".join(name for name, quantity, price in rows())
''',
    "low": '''

def low():
    return " ".join(name for name, quantity, price in rows() if int(quantity) < 10)
''',
    "count": '''

def count():
    return len(rows())
''',
    "export": '''

def export():
    return ";".join(name for name, quantity, price in rows())
''',
}
STOCK_BROKEN = '''

def export():
    for name, quantity, price in rows()
        # to be continued
'''
STOCK_END = '''

if __name__ == "__main__":
    print(globals()[sys.argv[1]]())
'''
READING = "    return [line.split(\";\") for line in lines[1:]]"
ADDING = "        result += int(quantity)"
#: the bugs: (the reading of the file, the addition), each gives another total
BUGS = (("    return [line.split(\";\") for line in lines[2:]]", ADDING),
        ("    return [line.split(\";\") for line in lines[1:-1]]", ADDING),
        (READING, "        result += int(quantity) if int(quantity) > 9 else 0"))
SUMMARIES = ("the stock of the shop", "what the shop has in stock", "a small inventory of the shop",
             "the inventory, from a CSV file", "questions about stock.csv", "the shop and its stock")
README_TOPICS = ("the opening hours", "the shelves", "the suppliers", "the returns", "the price tags", "the orders",
                 "the holidays", "the deliveries", "the cash desk", "the keys", "the visitors", "the storeroom",
                 "the cleaning", "the waste", "the alarm", "the customers", "the invoices", "the labels", "the parking",
                 "the packaging", "the scales", "the trolleys", "the lost property", "the first aid kit", "the heating")


def stock_program(summary, commands, broken=False, bug=None) -> str:
    reading, adding = BUGS[bug] if bug is not None else (READING, ADDING)
    return (STOCK_HEAD.format(summary=summary, reading=reading, adding=adding)
            + "".join(STOCK_COMMANDS[c] for c in commands) + (STOCK_BROKEN if broken else "") + STOCK_END)


def inventory(d):
    """The history of part 2 and what is to be found in it.

    ``c`` is the place of the last release, the good end of the bisection: ``m`` commits follow it; the first one git
    tests, in the middle, is in the run of commits whose program does not start, so a script that takes every failure
    for the bug ends on the wrong commit.
    """
    w = _writer(d, "inventory")
    rnd = w.rnd
    a = rnd.randint(4, 5)
    b = a + rnd.randint(7, 8)
    c = b + rnd.randint(11, 14)
    m = rnd.randint(27, 32)
    last = c + m
    middle = c + m // 2
    broken = (middle - 1, middle, middle + 1)
    guilty = rnd.randint(middle + 6, last - 3)
    setting = rnd.randint(a + 1, b - 1)
    moved = rnd.randint(c + 2, middle - 3)
    removal = rnd.choice([i for i in range(c + 1, middle - 2) if i != moved])
    words = [f"{x}-{rnd.randint(100, 999)}" for x in rnd.sample([x for x in WORDS if not d.code_word.startswith(x)], 2)]
    products = rnd.sample(WORDS, 9)
    quantities = [rnd.randint(12, 60) for _ in products]
    quantities[4] = rnd.randint(3, 9)
    total = sum(quantities)
    stock = "name;quantity;price\n" + "".join(f"{p};{q};{rnd.randint(2, 90)}\n" for p, q in zip(products, quantities))

    def settings(value, in_limits=False, width=80):
        line = f"{d.setting_key} = {value}\n"
        return ("[shop]\ncurrency = EUR\n" + ("" if in_limits else line) + f"[display]\nwidth = {width}\n"
                + ("[limits]\n" + line if in_limits else ""))

    def handover(word):
        return f"Handover\n\nThe key of the storeroom is at the reception.\nCode word: {word}\n"

    author = {}
    counted = d.counted_author
    while True:             # the counted person: three to six commits in the range, and others outside it
        for i in range(last + 1):
            author[i] = rnd.choice(d.team)
        inside = [author[i] for i in range(b + 1, c + 1)]
        if 3 <= inside.count(counted) <= 6 and inside.count(counted) != sum(1 for i in range(a + 1, b + 1)
                                                                            if author[i] == counted):
            break
    topics = rnd.sample(README_TOPICS, len(README_TOPICS))
    commands = ["names"]
    state = {"summary": SUMMARIES[0], "bug": None, "broken": False, "value": rnd.randint(2, 9), "limits": False,
             "width": 80}
    readme = "# Inventory\n\n`./stock.py total` prints how many articles are in stock.\n"
    commits, checks = [], 0

    def program():
        return {"stock.py": (EXECUTABLE, stock_program(state["summary"], commands, state["broken"], state["bug"]))}

    def config():
        return {"settings.ini": settings(state["value"], state["limits"], state["width"])}

    fillers = []
    for i in range(last + 1):
        who = _person(author[i], d.domain)
        if i == 0:
            step = ("Start the inventory", {"README.md": readme, "stock.csv": stock, **program(), **config()})
        elif i == 1:
            step = ("Add the handover notes", {DELETED_FILE: handover(words[0])})
        elif i == a - 1:
            step = ("Change the code word", {DELETED_FILE: handover(words[1])})
        elif i == b + 2:
            step = ("Update the handover notes", {DELETED_FILE: handover(d.code_word)})
        elif i == removal:
            step = ("Tidy up the documentation", {DELETED_FILE: None})
        elif i == setting:
            state["value"] = d.setting_value
            step = ("Adjust the settings", config())
        elif i == moved:
            state["limits"] = True
            step = ("Sort the settings by section", config())
        elif i == broken[0]:
            state["broken"] = True
            step = ("Start the export command", program())
        elif i == broken[-1] + 1:
            state["broken"] = False
            commands.append("export")
            step = ("Finish the export command", program())
        elif i == guilty:
            state["bug"] = rnd.randrange(len(BUGS))
            state["summary"] = SUMMARIES[1]
            step = ("Simplify the program", program())
        elif i in (a + 2, c + 1) and i != setting:
            commands.append("low" if i == a + 2 else "count")
            step = (f"Add the {commands[-1]} command", program())
        else:
            if not fillers:
                fillers = ["readme", "readme", "checks", "width", "summary"]
                rnd.shuffle(fillers)
            kind = fillers.pop()
            if kind == "summary" and not state["broken"]:
                state["summary"] = rnd.choice([s for s in SUMMARIES if s != state["summary"]])
                step = ("Reword the summary of the program", program())
            elif kind == "width":
                state["width"] = rnd.choice([x for x in range(60, 141, 10) if x != state["width"]])
                step = (f"Set the width to {state['width']}", config())
            elif kind == "checks" or not topics:
                checks += 1
                step = (f"Add check {checks}", {f"checks/{checks:02d}.txt": f"names {rnd.choice(products)}\n"})
            else:
                topic = topics.pop()
                readme += f"\n## About {topic}\n\nAsk {rnd.choice(d.team).split()[0]}.\n"
                step = (f"Write about {topic}", {"README.md": readme})
        commits.append(w.commit(*step, author=who))
    for name, place in zip(d.releases, (a, b, c)):
        w.history.tag(name, commits[place], f"Release {name[1:]}", w.people[0], commits[place].date + 600)
    return SimpleNamespace(history=w.history, commits=commits, setting=commits[setting], moved=commits[moved],
                           removal=commits[removal], broken=[commits[i] for i in broken], guilty=commits[guilty],
                           good=commits[c], total=total, count=inside.count(counted), tip=commits[-1],
                           old_words=words, spec=repository(INVENTORY, w.history))


# ---------------------------------------------------------------------------
# part 3: one repository per accident
# ---------------------------------------------------------------------------
LETTERS, CONFIG, SHOP = f"{HOME}/letters", f"{HOME}/config", f"{HOME}/shop"
THESIS, SITE = f"{HOME}/thesis", f"{HOME}/site"
CHAPTERS = ("the method", "the measurements", "the results", "the discussion")


def letters(d):
    w = _writer(d, "letters")
    w.commit("Start the letters", {"README.md": "One file per letter.\n"})
    before = w.commit("Add the address book", {"addresses.txt": f"{d.recipient}: {w.rnd.randint(1, 90)} Main Street\n"})
    name = d.recipient.replace(" ", "-")
    letter = {f"{name}.txt": f"To the {d.recipient}\n\nPlease find the {d.attachment} enclosed "
                             f"(reference {w.rnd.randint(1000, 9999)}).\n"}
    tip = w.commit(f"Add teh leter to the {d.recipient}", letter)
    enclosed = {f"{d.attachment}.txt": f"{d.attachment} number {w.rnd.randint(1000, 9999)}\n"}
    return SimpleNamespace(history=w.history, before=before, tip=tip, message=f"Add the letter to the {d.recipient}",
                           files=changed(tip.files, enclosed), spec=repository(LETTERS, w.history, files=enclosed))


def config_index(d):
    w = _writer(d, "config")
    base = {name: f"# {name}\nenabled = no\nworkers = {w.rnd.randint(2, 9)}\n" for name in INDEX_FILES}
    w.commit("Add the configuration files", base)
    tip = w.commit("Say what they are for", {"README.md": "The configuration of the three services.\n"})
    edited = {name: text.replace("enabled = no", "enabled = yes") + f"limit = {w.rnd.randint(100, 900)}\n"
              for name, text in base.items()}
    return SimpleNamespace(history=w.history, tip=tip, base=base, edited=edited,
                           spec=repository(CONFIG, w.history, files=edited, ops=[["add", "-A"]]))


def shop(d):
    w = _writer(d, "shop")
    rates = ["[prices]", "vat = 20", "rounding = 2", "currency = EUR", "", "[delivery]", "free_above = 50", "days = 3",
             "", "[loyalty]", f"points = {w.rnd.randint(2, 9)}"]
    w.commit("Open the shop", {"rates.ini": "\n".join(rates) + "\n", "README.md": "# Shop\n",
                               "delivery.txt": f"Orders leave at {w.rnd.randint(10, 17)}:00.\n"})
    w.commit("List the products", {"products.csv": f"{w.rnd.choice(WORDS)};{w.rnd.randint(5, 99)}\n"})
    rates[1] = "vat = 2"
    bad = w.commit("Clean up the rates", {"rates.ini": "\n".join(rates) + "\n", "delivery.txt": None})
    rates[-1] = f"points = {w.rnd.randint(10, 20)}"
    w.commit("More points for the regular customers", {"rates.ini": "\n".join(rates) + "\n"})
    tip = w.commit("Welcome the visitors", {"README.md": f"# Shop\n\nWelcome to the {w.rnd.choice(WORDS)} shop.\n"})
    rates[1] = "vat = 20"
    expected = changed(tip.files, {"rates.ini": "\n".join(rates) + "\n",
                                   "delivery.txt": w.history.commits[bad.parents[0]].files["delivery.txt"]})
    refs = {"refs/heads/main": tip, "refs/remotes/origin/main": tip}
    return SimpleNamespace(history=w.history, bad=bad, tip=tip, expected=expected,
                           spec=repository(SHOP, w.history, refs=refs, config=_published(d, "shop")))


def _published(d, name: str, branch: str = "main") -> list:
    return [("remote.origin.url", UNPUBLISHED_URL.format(domain=d.domain, name=name)),
            ("remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*"),
            (f"branch.{branch}.remote", "origin"), (f"branch.{branch}.merge", f"refs/heads/{branch}")]


def thesis(d):
    w = _writer(d, "thesis")
    first = w.commit("Write the outline", {"outline.md": f"# {w.rnd.choice(WORDS).capitalize()}\n\n1. Introduction\n"})
    base = w.commit("Write the introduction", {"introduction.md": f"It started in {w.rnd.randint(1950, 2020)}.\n"})
    log = [(first, "commit (initial): Write the outline"), (base, "commit: Write the introduction")]
    lost = base
    for i in range(d.lost_chapters):
        lost = w.commit(f"Write {CHAPTERS[i]}", {f"chapter{i + 1}.md": f"# {CHAPTERS[i].capitalize()}\n\n"
                                                 f"{w.rnd.randint(100, 999)} words.\n"})
        log.append((lost, f"commit: {lost.subject}"))
    log.append((base, f"reset: moving to HEAD~{d.lost_chapters}"))
    tip = w.commit("Add the bibliography", {"bibliography.md": f"- {w.rnd.choice(NAMES)}, 2019\n"}, parents=[base])
    log.append((tip, "commit: Add the bibliography"))
    return SimpleNamespace(history=w.history, lost=lost, tip=tip,
                           spec=repository(THESIS, w.history, reflog=log, refs={"refs/heads/main": tip}))


def _page(title_, body) -> str:
    return f"<html>\n<head><title>{title_}</title></head>\n<body>\n{body}\n</body>\n</html>\n"


def site(d):
    w = _writer(d, "site")
    wrong = "555-0000"
    w.commit("Start the site", {"index.html": _page("Home", "<h1>Welcome</h1>"), "style.css": "body { margin: 0 }\n"})
    main = w.commit("Add the contact page", {"contact.html": _page("Contact", f"<p>Phone: {wrong}</p>")})
    w.history.at(d.topic, main)
    index = _page("Home", f"<h1>Welcome</h1>\n<a href=\"{d.topic}.html\">{d.topic}</a>")
    topic = w.commit(f"Link the {d.topic} from the home page", {"index.html": index}, branch=d.topic)
    work = {"index.html": index.replace("</a>", f"</a>\n<p>{w.rnd.choice(WORDS)} (to be written)</p>"),
            f"{d.topic}.html": _page(d.topic.capitalize(), f"<p>draft {w.rnd.randint(100, 999)}</p>")}
    fixed = changed(main.files, {"contact.html": _page("Contact", f"<p>Phone: {d.phone}</p>")})
    return SimpleNamespace(history=w.history, main=main, topic=topic, work=work, fixed=fixed, wrong=wrong,
                           spec=repository(SITE, w.history, branch=d.topic, files=work))


# ---------------------------------------------------------------------------
# part 4 and the bonus
# ---------------------------------------------------------------------------
BLOG, SERVICE, LIBRARY, GARDEN = f"{HOME}/blog", f"{HOME}/service", f"{HOME}/library", f"{HOME}/garden"


def blog(d):
    w = _writer(d, "blog")
    w.commit("Start the blog", {"README.md": "# Blog\n", "posts/hello.md": "Hello.\n"})
    main = w.commit("Write a second post", {"posts/second.md": f"About {w.rnd.choice(WORDS)}.\n"})
    w.history.at(d.blog_branch, main)
    words = d.blog_branch.replace("-", " ")
    w.commit(f"Prepare the {words}", {f"{d.blog_branch}.md": "To do.\n"}, branch=d.blog_branch)
    topic = w.commit(f"Finish the {words}", {f"{d.blog_branch}.md": f"Done in {w.rnd.randint(2, 9)} days.\n",
                                             "README.md": f"# Blog\n\nNow with the {words}.\n"}, branch=d.blog_branch)
    return SimpleNamespace(history=w.history, main=main, topic=topic, spec=repository(BLOG, w.history))


def _service_conf(port, timeout) -> str:
    return f"# the settings of the service\nname = service\nport = {port}\ntimeout = {timeout}\nworkers = 4\n"


def service(d):
    w = _writer(d, "service")
    old_port, old_timeout = 8080, 30
    changes = "# Changes\n\n- first version\n"
    base = w.commit("Start the service", {"service.conf": _service_conf(old_port, old_timeout), "CHANGES.md": changes,
                                          "run.sh": (EXECUTABLE, "#!/bin/sh\necho started\n")})
    w.history.at(d.service_branch, base)
    theirs = f"- timeout raised to {d.timeout} seconds\n"
    ours = f"- the service listens on port {d.port}\n"
    script = {f"{d.service_branch}.sh": (EXECUTABLE, f"#!/bin/sh\nsleep {w.rnd.randint(2, 9)}\n")}
    w.commit("Add a script for the tests", script, branch=d.service_branch)
    topic = w.commit("Raise the timeout", {"service.conf": _service_conf(old_port, d.timeout),
                                           "CHANGES.md": changes + theirs}, branch=d.service_branch)
    main = w.commit("Move to another port", {"service.conf": _service_conf(d.port, old_timeout),
                                             "CHANGES.md": changes + ours})
    main = w.commit("Thank the testers", {"THANKS": f"{w.rnd.choice(NAMES)}\n"})
    resolved = {"service.conf": _service_conf(d.port, d.timeout), "CHANGES.md": changes + ours + theirs}
    return SimpleNamespace(history=w.history, main=main, topic=topic, resolved=resolved, ours=ours, theirs=theirs,
                           expected=changed(changed(main.files, script), resolved),
                           spec=repository(SERVICE, w.history))


def library(d):
    w = _writer(d, "library")
    wrong = d.loan_days + 100

    def loans(days, renewals=1):
        return (f'"""The loans of the library."""\n\nDAYS = {days}\n\n\ndef due(day):\n    return day + DAYS\n'
                f"\n\ndef renewals():\n    return {renewals}\n")

    base = w.commit("Start the library", {"loans.py": loans(wrong), "books.csv": f"{w.rnd.choice(WORDS)};1\n"})
    w.history.at(d.release_branch, base)
    release = w.commit("Prepare the release", {"VERSION": d.release_branch.split("-")[1] + "\n"},
                       branch=d.release_branch)
    w.commit("Order new books", {"books.csv": f"{w.rnd.choice(WORDS)};2\n"})
    fix = w.commit("Fix the length of the loans", {"loans.py": loans(d.loan_days)})
    main = w.commit("Allow more renewals", {"loans.py": loans(d.loan_days, 3), "news.md": "Three renewals.\n"})
    return SimpleNamespace(history=w.history, release=release, fix=fix, main=main, wrong=wrong,
                           expected=changed(release.files, {"loans.py": loans(d.loan_days)}),
                           spec=repository(LIBRARY, w.history))


def garden(d):
    w = _writer(d, "garden")
    wrong = d.watering_limit * 10
    w.commit("Plan the garden", {"README.md": "# Garden\n", "plan.md": "Beds: 4\n"})
    main = w.commit("Set the watering", {"watering.ini": f"[watering]\nlimit = {wrong}\nhour = 6\n"})
    w.history.at(d.garden_branch, main)
    topic = w.commit(f"Draw the {d.garden_branch.replace('-', ' ')}", {"plan.md": "Beds: 4\nPaths: 2\n"},
                     branch=d.garden_branch)
    work = {"plan.md": f"Beds: 4\nPaths: 2\nTrees: {w.rnd.randint(3, 30)}\n", "ideas.txt": f"{w.rnd.choice(WORDS)}?\n"}
    fixed = changed(main.files, {"watering.ini": f"[watering]\nlimit = {d.watering_limit}\nhour = 6\n"})
    return SimpleNamespace(history=w.history, main=main, topic=topic, work=work, fixed=fixed, wrong=wrong,
                           spec=dict(repository(GARDEN, w.history, branch=d.garden_branch, files=work),
                                     related=[HOTFIX_DIR]))


# ---------------------------------------------------------------------------
# part 5
# ---------------------------------------------------------------------------
ATLAS, PARSER = f"{HOME}/atlas", f"{HOME}/parser"
PARSER_BRANCH = "option"


def atlas(d):
    w = _writer(d, "atlas")
    w.commit("Start the atlas", {"README.md": "# Atlas\n", "maps/europe.txt": f"{w.rnd.randint(40, 50)} countries\n"})
    base = w.commit("Add Africa", {"maps/africa.txt": f"{w.rnd.randint(50, 60)} countries\n"})
    w.history.at(d.rewrite_branch, base)
    words = d.rewrite_branch.replace("-", " ")
    steps = [(f"Describe the {words}", {f"{d.rewrite_branch}.md": f"The {words}, first draft.\n"}),
             (f"Draw the {words}", {f"{d.rewrite_branch}.svg": f"<svg width=\"{w.rnd.randint(100, 900)}\"/>\n"}),
             (f"Show the {words} on every map", {"README.md": f"# Atlas\n\nWith the {words}.\n"})]
    topic = [w.commit(*step, branch=d.rewrite_branch) for step in steps]
    w.commit("Add Asia", {"maps/asia.txt": f"{w.rnd.randint(45, 50)} countries\n"})
    main = w.commit("Add Oceania", {"maps/oceania.txt": f"{w.rnd.randint(12, 16)} countries\n"})
    expected, files = [], main.files
    for message, changes in steps:
        files = changed(files, changes)
        expected.append((message, files))
    return SimpleNamespace(history=w.history, main=main, topic=topic, expected=expected,
                           spec=repository(ATLAS, w.history, branch=d.rewrite_branch))


def parser(d):
    """Seven commits that should be three: the option (1 + 3 + 7), its documentation (5), its tests (2)."""
    w = _writer(d, "parser")
    option = d.option
    width = w.rnd.randint(50, 99)

    def program(level, debug=False):
        lines = ['"""parser: reads the lines of a file."""', "import sys", "", "",
                 "def read(path):", "    with open(path) as f:", "        lines = f.read().splitlines()"]
        lines += ['    print("DEBUG", lines)'] if debug else []
        lines += ["    return lines", "", "", "def show(lines):", f"    for line in lines[:{width}]:",
                  "        print(line)", "", ""]
        if level >= 1:
            lines += [f"def {option}(lines):", '    """What the option does to the lines."""']
            lines += {1: ["    return lines"], 2: ["    lines = [x.strip() for x in lines]", "    return lines"],
                      3: ["    lines = [x.strip() for x in lines if x]", "    return lines"]}[level]
            lines += ["", ""]
        return "\n".join(lines + ['if __name__ == "__main__":', "    show(read(sys.argv[1]))"]) + "\n"

    base = w.commit("Start the parser", {"parser.py": program(0), "README.md": "# Parser\n"})
    w.history.at(PARSER_BRANCH, base)
    tests = {f"tests/{option}.txt": f"{w.rnd.choice(WORDS)}\n"}
    readme = {"README.md": f"# Parser\n\n`--{option}` works on the lines.\n"}
    steps = [(f"Add the {option} option", {"parser.py": program(1)}),
             (f"Add tets for the {option} option", tests),
             ("wip", {"parser.py": program(2)}),
             ("Print everything", {"parser.py": program(2, debug=True)}),
             (f"Document the {option} option", readme),
             ("Remove the debug print", {"parser.py": program(2)}),
             (f"Fix the {option} option", {"parser.py": program(3)})]
    topic = [w.commit(*step, branch=PARSER_BRANCH) for step in steps]
    expected, files = [], base.files
    for message, changes in ((f"Add the {option} option", {"parser.py": program(3)}),
                             (f"Document the {option} option", readme), (f"Add tests for the {option} option", tests)):
        files = changed(files, changes)
        expected.append((message, files))
    return SimpleNamespace(history=w.history, base=base, topic=topic, tip=topic[-1], expected=expected,
                           spec=repository(PARSER, w.history, branch=PARSER_BRANCH))


#: the exercises of each part: the machine, the functions that describe its repositories
EXERCISES_OF = {"part1": ("laptop", (station, converter)), "part2": ("history", (inventory,)),
                "part3": ("undo", (letters, config_index, shop, thesis, site)),
                "part4": ("merge", (blog, service, library)), "part5": ("rewrite", (atlas, parser)),
                "bonus": ("merge", (garden,))}


# ---------------------------------------------------------------------------
# the solutions: shown by the questions to the instructor, run by the states
# ---------------------------------------------------------------------------
def solve_identity(d) -> str:
    person = identity(d)
    return f"""git config --global user.name "{person.name}"
git config --global user.email {person.email}
git config --global init.defaultBranch main
"""


def solve_station(d) -> str:
    return f"""cd ~/station
git init
cat > .gitignore <<'END'
*.{d.ignored_ext}
!{reference_sample(d)}
{d.output_dir}/
END
git add .gitignore README.md station.py
git commit -m "{STATION_COMMITS[0]}"
git add settings.ini samples
git commit -m "{STATION_COMMITS[1]}"
"""


def solve_converter(d) -> str:
    return f"""cd ~/converter
printf 'y\\nn\\n' | git add -p convert.py
git commit -m "{CONVERTER_MESSAGE}"
"""


def solve_tags(d) -> str:
    return f"""cd ~/inventory
git tag {TAG_SETTING} $(git log --format=%h -S'{d.setting_key} = {d.setting_value}' -- settings.ini | tail -n 1)
git tag {TAG_REMOVAL} $(git log --format=%h --diff-filter=D -- {DELETED_FILE})
"""


def solve_questions(d) -> str:
    first, last = d.releases[1:]
    return f"""cd ~/inventory
git log --oneline --author='{d.counted_author}' {first}..{last} | wc -l
deletion=$(git log --format=%h --diff-filter=D -- {DELETED_FILE})
git show $deletion~1:{DELETED_FILE}
"""


def solve_bisect(d) -> str:
    return f"""cd ~/inventory
cat > ~/check-total <<'END'
#!/bin/sh
total=$(./stock.py total) || exit 125
[ "$total" = {inventory(d).total} ]
END
chmod +x ~/check-total
git bisect start main {d.releases[-1]}
git bisect run ~/check-total
git tag {TAG_BUG} refs/bisect/bad
git bisect reset
"""


def solve_letters(d) -> str:
    return f"""cd ~/letters
git add {d.attachment}.txt
git commit --amend -m "{letters(d).message}"
"""


def solve_config(d) -> str:
    _, unstaged, restored = d.index_roles
    return f"""cd ~/config
git restore --staged {unstaged}
git restore --staged --worktree {restored}
"""


def solve_shop(d) -> str:
    return f"""cd ~/shop
git log --stat
git revert --no-edit {shop(d).bad.short}
"""


def solve_thesis(d) -> str:
    return f"""cd ~/thesis
git reflog
git branch {RESCUED} {thesis(d).lost.short}
"""


def solve_site(d) -> str:
    return f"""cd ~/site
git stash -u
git switch main
sed -i 's/{site(d).wrong}/{d.phone}/' contact.html
git commit -am "{SITE_MESSAGE}"
git switch {d.topic}
git stash pop
"""


def solve_blog(d) -> str:
    return f"""cd ~/blog
git merge --no-ff --no-edit {d.blog_branch}
git branch -d {d.blog_branch}
"""


def solve_service(d) -> str:
    resolved = service(d).resolved
    return f"""cd ~/service
git merge {d.service_branch} || true
cat > service.conf <<'END'
{resolved["service.conf"]}END
cat > CHANGES.md <<'END'
{resolved["CHANGES.md"]}END
git add service.conf CHANGES.md
git commit --no-edit
"""


def solve_library(d) -> str:
    return f"""cd ~/library
git switch {d.release_branch}
git cherry-pick -x {library(d).fix.short}
"""


def solve_garden(d) -> str:
    return f"""cd ~/garden
git worktree add -b {HOTFIX_BRANCH} ~/garden-hotfix main
cd ~/garden-hotfix
sed -i 's/^limit = .*/limit = {d.watering_limit}/' watering.ini
git commit -am "{GARDEN_MESSAGE}"
"""


def solve_atlas(d) -> str:
    return """cd ~/atlas
git rebase main
"""


def solve_parser(d) -> str:
    p = parser(d)
    option, tests, wip, _, readme, _, fix = [c.short for c in p.topic]
    return f"""cd ~/parser
cat > ~/todo <<'END'
pick {option}
fixup {wip}
fixup {fix}
pick {readme}
pick {tests}
exec git commit --amend -m "{p.expected[2][0]}"
END
GIT_SEQUENCE_EDITOR="cp $HOME/todo" git rebase -i main
"""


SOLUTIONS = {"part1": (solve_identity, solve_station, solve_converter),
             "part2": (solve_tags, solve_questions, solve_bisect),
             "part3": (solve_letters, solve_config, solve_shop, solve_thesis, solve_site),
             "part4": (solve_blog, solve_service, solve_library), "part5": (solve_atlas, solve_parser),
             "bonus": (solve_garden,)}


def script_cmd(script: str) -> str:
    """One line that runs a script in bash as the student would type it, and stops at its first error."""
    return f'HOME={HOME} bash -ec "$(echo {base64.b64encode(script.encode()).decode()} | base64 -d)"'


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "laptop": {"image": IMAGE, "color": "lightyellow"},
        "history": {"image": IMAGE, "color": "lightblue"},
        "undo": {"image": IMAGE, "color": "lightpink"},
        "merge": {"image": IMAGE, "color": "lightgreen"},
        "rewrite": {"image": IMAGE, "color": "lavender"},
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
            + info_subtitle(tr("What git keeps"), tag="objects")
            + tr("""

A **repository** is a directory whose sub-directory `.git` holds a history. The history is made of
**commits**. A commit keeps:

- the content of **all** the files of the project at one moment (not only what changed);
- an author, a date and a message;
- its **parent**, the commit it was made from. A merge has two parents, the first commit has none.

The name of a commit is its **id**, 40 hexadecimal digits computed from all of this; the first seven are
usually enough (`1a2b3c4`). Another message, another parent or one more letter in a file give another id: a
commit is **never modified**. The commands that seem to change one make a new commit and leave the old one
aside. This is why almost everything can be recovered (section @@ref:reflog@@).

A change goes through three places:

| place | what it is | how a change gets there |
|-------|------------|-------------------------|
| working tree | the files you edit | your editor |
| index (or staging area) | the content of the **next** commit | `git add` |
| repository | the commits | `git commit` |

The other names are only labels put on commits:

- a **branch** (`main`) moves to the new commit each time you commit on it;
- a **tag** (`v7.1`) stays where it was put: it marks a release;
- `HEAD` is where you are: usually a branch, the **current branch**.

Every command accepts an id, a branch or a tag. `HEAD~1` is the parent of `HEAD`, `HEAD~3` goes back three
commits, `v7.1~1` is the parent of the commit `v7.1` marks.

`git status` is the command to type when in doubt: it tells the current branch, what is in the index, what
is not, and often the command that comes next.
""")
            + info_subtitle(tr("Settings"), tag="identity")
            + tr("""

Each commit holds the name and the address of its author. Give them once, for all your repositories:

```
git config --global user.name "Ann Lee"
git config --global user.email ann.lee@company.example
git config --global init.defaultBranch main
git config --global core.editor vim
```

- `--global` writes `~/.gitconfig`: the settings of your account. `--system` writes `/etc/gitconfig`, for
  every account of the machine. Without option, `git config` writes `.git/config`: the settings of the
  current repository only. The closest one wins: repository, then account, then system.
- `git config --list --show-origin` lists the settings with the file each one comes from.
- `init.defaultBranch` is the name of the first branch of the repositories you will create; without it,
  git calls it `master` and prints a long hint.
- Without a name, git builds one from the account and the machine (`root <root@host>`), commits, and only
  warns: `Your name and email address were configured automatically`.
""")
            + info_subtitle(tr("A first repository"), tag="first")
            + tr("""

```
cd ~/project
git init                        # makes .git: the directory is now a repository
git status                      # everything is "untracked"
git add README.md src           # these files, and all of src, go to the index
git commit -m "Add the parser"  # the index becomes a commit
git log                         # the history, the newest commit first
```

- `git add FILE` copies the **present** content of the file to the index. After another edit, add it again.
- `git commit` without `-m` opens an editor for the message. A good message says what the commit does, in
  the imperative, in one short line: *Add the parser*. A blank line, then details if they are needed.
- `git commit -a` adds the modified files first, but never the untracked ones.
- One commit, one idea: such a commit can be read, undone and moved alone.

What is where:

| command | what it compares |
|---------|------------------|
| `git diff` | the working tree with the index: what is **not yet** added |
| `git diff --staged` | the index with the last commit: what `git commit` will record |
| `git status --short` | two letters per file: the first for the index, the second for the working tree |

```
$ git status --short
M  parser.py        # changed, and in the index
 M lexer.py         # changed, not in the index
MM main.py          # in the index, then changed again
A  grammar.txt      # a new file, in the index
?? notes.txt        # untracked
```
""")
            + info_subtitle(tr("Files to ignore"), tag="ignore")
            + tr("""

What a program produces, the temporary files and the secrets do not belong in a repository. The file
`.gitignore`, committed like the others, lists them, one pattern per line:

```
# comments and blank lines are allowed
*.log
cache/
/notes.txt
!important.log
```

- `*.log`: the names that end with `.log`, in **every** directory;
- `cache/`: every **directory** named `cache`, at any depth, with all it holds;
- `/notes.txt`: a leading `/` ties the pattern to the directory of the `.gitignore`: `docs/notes.txt` is not
  ignored;
- `!important.log`: an **exception**. The last pattern that matches wins, so an exception comes **after**
  the rule it relaxes.

An exception cannot reach into an ignored **directory**: git does not even open it. With `cache/` ignored,
`!cache/keep.txt` has no effect.

`git check-ignore -v NAME` tells which line of which file ignores a name, and prints nothing for a name that
is not ignored (the name need not exist). `git status --ignored` lists the ignored files.

`.gitignore` only concerns **untracked** files: a file already committed is still followed.
`git rm --cached FILE` takes it out of the index and leaves it on the disk.
""")
            + info_subtitle(tr("Committing a part of a file"), tag="hunks")
            + tr("""

Two unrelated changes in one file should make two commits. `git add -p FILE` (`--patch`) shows the changes
one block (**hunk**) at a time and asks:

| answer | effect |
|--------|--------|
| `y` | adds this hunk to the index |
| `n` | leaves it out |
| `s` | splits it into smaller ones, when unchanged lines separate them |
| `e` | opens the hunk in the editor, to choose the lines |
| `q` | stops here |

Afterwards `git diff --staged` shows what will be committed and `git diff` what stays. Commit **without**
`-a` and without naming the file: both would take the whole file. `git restore -p` and `git stash -p` work
the same way.
""")
            + info_subtitle(tr("Reading the history"), tag="log")
            + tr("""

| command | what it shows |
|---------|---------------|
| `git log --oneline` | one line per commit |
| `git log --oneline --graph --all` | every branch, with the lines that join the commits |
| `git log --stat` | the files each commit changes (`-p`: the changes themselves) |
| `git log -5` | the last five commits |
| `git log --author='Ann Lee'` | the commits of one author |
| `git log --grep=parser` | the commits whose **message** holds a word |
| `git log -- FILE` | the commits that changed this file |
| `git show ID` | one commit: message and changes |
| `git show ID:docs/plan.txt` | a file as it was in this commit |

**Ranges.** `git log A..B` shows the commits of `B` that `A` does not have: `git log v7.1..v7.2` is what the
release 7.2 brought (the commit of `v7.1` is not in it, the one of `v7.2` is). `git log main..topic` is what
a branch adds. These options combine, and `| wc -l` counts the lines of `--oneline`.

Long outputs open in a pager: `q` leaves it, `/` searches. `git --no-pager log` does without.

**Tags.** `git tag v7.2` puts a tag on the current commit, `git tag v7.2 ID` on another one; with
`-a -m "Release 7.2"` the tag is **annotated**: it has an author, a date and a message, which is what
releases use. `git tag` lists them, `git tag -d NAME` removes one; to move a tag, remove it and put it
again.
""")
            + info_subtitle(tr("When did this line change?"), tag="search")
            + tr("""

- `git blame FILE` writes in front of each line the last commit that touched it. That is not always the one
  you look for: a line that was moved or indented again belongs to the commit that moved it.
- `git log -S'TEXT' -- FILE` lists the commits that change **the number of times** `TEXT` appears in the
  file: the one that brings it and the one that takes it away, not those that move it inside the file. The
  oldest line of the list is the arrival.
- `git log -G'REGEXP' -- FILE` lists every commit whose changed lines match, moves included.
- `git log -L10,20:FILE` follows lines 10 to 20 through the history.

**A deleted file.** Its history is still there. `git log -- docs/plan.txt` lists its commits, the first of
the list being the one that deleted it; the `--` is needed, since without it git answers `ambiguous
argument` for a file that no longer exists. `git log --diff-filter=D --summary` lists every deletion. In the
commit that deletes the file it is already gone: ask its **parent**, `git show ID~1:docs/plan.txt`.
""")
            + info_subtitle(tr("Finding the commit that broke something"), tag="bisect")
            + tr("""

It worked in the last release, it does not any more, and a hundred commits lie between. `git bisect` cuts the
range in two at each step: seven tests are enough for a hundred commits.

```
git bisect start
git bisect bad                 # the current commit is broken
git bisect good v7.1           # this one worked
```

Git checks out a commit in the middle. Test it, then answer `git bisect good` or `git bisect bad`, until git
names the **first bad commit**. `git bisect reset` ends the search and brings you back to your branch: until
then you are on an old commit, without a current branch.

**Automatically.** `git bisect run SCRIPT` runs a program at each step and reads its exit status:

| status | meaning |
|--------|---------|
| 0 | good |
| 1 to 127, but 125 | bad |
| 125 | this commit **cannot be tested**: git tries a neighbour |

```
#!/bin/sh
make || exit 125              # it does not build: neither good nor bad
./run-the-test                # its status is the answer
```

The status 125 matters. Between a good and a bad commit there are often a few that do not even start, for
another reason. Calling them *bad* leads to the wrong commit. By hand, the same answer is
`git bisect skip`.

The script must be executable, and stay **outside** the repository (or untracked): git changes the files at
each step.
""")
            + info_subtitle(tr("Undoing: which command?"), tag="files")
            + tr("""

| you want to | command |
|-------------|---------|
| take a file out of the index, its changes staying in the file | `git restore --staged FILE` |
| throw away the changes of a file that are not in the index | `git restore FILE` |
| put a file back as in the last commit, index included | `git restore --staged --worktree FILE` |
| take a file from another commit | `git restore --source=ID FILE` |
| delete the untracked files (`-n`: only list them) | `git clean -d -f` |
| correct the last commit | `git commit --amend` (section @@ref:commits@@) |
| cancel an older commit, keeping the history | `git revert ID` (section @@ref:commits@@) |
| move the branch back | `git reset` (section @@ref:commits@@) |
| put unfinished work aside | `git stash` (section @@ref:stash@@) |

What was never committed nor added cannot be recovered: `git restore FILE`, `git reset --hard` and
`git clean` throw it away without asking.

Older documents use `git reset HEAD FILE` for the first line and `git checkout -- FILE` for the second:
these forms still work.
""")
            + info_subtitle(tr("Undoing commits"), tag="commits")
            + tr("""

**The last commit**: `git commit --amend` replaces it by a new one, made of the present index, with the same
parent. Add the forgotten file first; `-m` gives another message, `--no-edit` keeps it.

**Any commit, already shared**: `git revert ID` makes a **new** commit that applies the opposite of `ID`. The
history keeps both, and the others receive the correction as any other commit. If later commits touched the
same lines there is a conflict (section @@ref:conflicts@@), ended by `git revert --continue`, or cancelled by
`git revert --abort`.

**The last commits, never shared**: `git reset ID` moves the current branch to `ID`:

| option | the index | the files |
|--------|-----------|-----------|
| `--soft` | kept | kept |
| `--mixed` (default) | reset | kept |
| `--hard` | reset | **reset**: the unfinished work is lost |

**The rule.** A commit that others may have (it was pushed) is not rewritten: no `--amend`, no `reset`, no
`rebase` on it, only `git revert`. Rewriting makes other commits; those who have the old ones would get both.
`git status` and `git log` show how far the server is: `origin/main` is the last known position of the branch
`main` there.
""")
            + info_subtitle(tr("Lost commits: the reflog"), tag="reflog")
            + tr("""

A commit that no branch leads to any more is not deleted at once. Git notes each position of `HEAD` in the
**reflog**:

```
$ git reflog
5e6f7a8 HEAD@{0}: reset: moving to HEAD~2
1a2b3c4 HEAD@{1}: commit: Add the index
9c8b7a6 HEAD@{2}: commit: Add the glossary
0d1e2f3 HEAD@{3}: commit: Start the book
```

The newest line is the first. Each line gives the commit `HEAD` was on **after** the action it describes: just
before the `reset`, `HEAD` was on `1a2b3c4`. A label on that commit brings it back, with all its ancestors:

```
git branch found 1a2b3c4        # a branch there, nothing else moves
```

`git reset --hard 1a2b3c4` would also bring it back, but it moves the current branch, and the commits made
since would be lost in their turn.

The reflog belongs to **this** repository: a clone does not have it. Its lines are kept 90 days, 30 days for
the commits no branch leads to. `git fsck --lost-found` finds the commits even the reflog does not name.
""")
            + info_subtitle(tr("Branches"), tag="branches")
            + tr("""

```
git switch -c topic            # makes the branch topic here and goes on it
git switch main                # goes back
git branch                     # lists the branches, * for the current one
git branch -d topic            # deletes a merged branch; -D also one that is not
```

A branch is only a name on a commit: making one costs nothing, and deleting a merged one loses nothing.

`git switch` changes the files. It carries your uncommitted changes along when it can, and refuses when they
would be overwritten:

```
error: Your local changes to the following files would be overwritten by checkout:
```

Commit them, or put them aside (section @@ref:stash@@). `git checkout topic` and `git checkout -b topic` are
the older forms.
""")
            + info_subtitle(tr("Putting work aside: stash"), tag="stash")
            + tr("""

`git stash` puts the changes of the working tree and of the index in a drawer and gives a clean tree.

```
git stash -u                   # -u: the untracked files too
git switch main                # ... the urgent work, committed ...
git switch topic
git stash pop                  # takes the changes back and empties the drawer
```

- Without `-u` the untracked files stay in the directory, and follow you to the other branch.
- `git stash list` shows the drawer, `git stash show -p` its last content. `git stash pop` puts the changes
  back on the **current** branch: go back to the right one first.
- After a conflict, `pop` keeps the entry: `git stash drop` removes it once all is in order.
""")
            + info_subtitle(tr("Merging"), tag="merge")
            + tr("""

`git merge topic` brings the commits of `topic` into the **current** branch: go on `main` first.

- When `main` has not moved since `topic` was made, git only moves `main` forward: it is a **fast-forward**,
  without any new commit. Afterwards nothing shows that there was a branch.
- Otherwise git makes a **merge commit**, with two parents: `main`, then `topic`.
- `git merge --no-ff topic` makes the merge commit in every case. Many teams want it: the merge shows what
  belonged together, and `git log --first-parent` lists the finished pieces of work.

`git log --oneline --graph` shows the difference. `git branch -d topic` then removes the name.
""")
            + info_subtitle(tr("Conflicts"), tag="conflicts")
            + tr("""

Git merges by itself the changes made in different places. When both sides changed the same lines, it stops
and asks you:

```
CONFLICT (content): Merge conflict in app.conf
Automatic merge failed; fix conflicts and then commit the result.
```

The file holds both versions:

```
<<<<<<< HEAD
color = blue
=======
color = green
>>>>>>> topic
```

The upper one is that of the current branch, the lower one that of the branch being merged.

1. `git status` lists the files `both modified`.
2. Edit each one: write what the result must be (one side, the other, or something of both) and remove the
   three marker lines.
3. `git add FILE` says that the file is settled.
4. `git commit` ends the merge, with the message git has prepared.

`git merge --abort` goes back to the state before the merge. `git restore --theirs FILE` or `--ours` takes one
whole side. With `git config merge.conflictStyle zdiff3`, the markers also show the common ancestor, which
tells what **each** side changed.

Git checks nothing: a file added with its markers is committed with them. `git diff --check` finds the markers
left in the files, `git diff --staged --check` those of the files already added.
""")
            + info_subtitle(tr("Bringing one commit"), tag="pick")
            + tr("""

A bug is fixed on `main`; the branch of an older release needs the fix, and nothing else from `main`. Merging
would bring everything. `git cherry-pick ID` applies **one** commit on the current branch:

```
git switch stable
git cherry-pick -x 1a2b3c4
```

The result is another commit, with another id and the same message. `-x` adds the line
`(cherry picked from commit ...)`: without it nothing links the two. A conflict is settled as in a merge,
then `git cherry-pick --continue`.
""")
            + info_subtitle(tr("Moving a branch: rebase"), tag="rebase")
            + tr("""

`main` has moved since `topic` was made. There are two ways to put them together:

- merge `main` into `topic`: a merge commit, the history as it happened;
- **rebase** `topic` on `main`: git applies the commits of `topic` again, one by one, after the last commit
  of `main`. The history is a straight line, as if the work had started today.

```
git switch topic
git rebase main
```

The commits get new ids: the rule of section @@ref:commits@@ holds, only for a branch nobody else uses. A
conflict stops the rebase at one commit: settle it, `git add`, then `git rebase --continue`;
`git rebase --abort` puts everything back.
""")
            + info_subtitle(tr("Cleaning a series of commits"), tag="interactive")
            + tr("""

Before sharing a branch, make its history worth reading. `git rebase -i main` opens the list of its commits in
the editor, **the oldest first**:

```
pick 1a2b3c4 Add the index
pick 5e6f7a8 Add the glosary
pick 9c8b7a6 oops, forgot a page of the index
```

You write in it what git must do, from top to bottom:

| word | effect |
|------|--------|
| `pick` | keeps the commit |
| `reword` | keeps it, and opens the editor for another message |
| `fixup` | melts it into the commit of the line **above**, its message being lost |
| `squash` | the same, with both messages to edit |
| `drop`, or the line deleted | leaves it out |
| `edit` | stops after it, to change it |

The order of the lines is the order of the commits: move them. Here, the third line goes under the first and
becomes `fixup`, the second becomes `reword`. Save, leave the editor, and git does it.

- Before: `git branch backup` keeps the old series. After: `git diff backup` must be empty when only the
  history was to change.
- Commits that touch the same lines do not move freely past one another: git stops on a conflict, and
  `git rebase --abort` lets you try another order.
- While you work, `git commit --fixup=ID` makes a commit meant to be melted into `ID`;
  `git rebase -i --autosquash main` then prepares the list by itself.
""")
            + info_subtitle(tr("Two working trees at once"), tag="worktree")
            + tr("""

`git stash` interrupts what you are doing. `git worktree` gives a **second directory** to the same repository,
on another branch, while the first one stays exactly as it is:

```
git worktree add ../project-fix stable         # an existing branch
git worktree add -b fix ../project-fix main    # a new branch, starting at main
git worktree list
git worktree remove ../project-fix             # refused while it holds modified files
```

The commits, the branches and the tags are common to both. One branch can be checked out in one place only:
git answers `is already used by worktree at` otherwise. A directory deleted by hand stays in the list until
`git worktree prune`.
""")
            + info_subtitle(tr("Getting help"), tag="help")
            + tr("""

`git help COMMAND` opens the manual, `git COMMAND -h` lists the options. Before a command you are not sure of,
`cp -a project project.copy` keeps everything, history included: a repository is only a directory.
""")
        )

    def initial(self):
        """The addresses, the identity of machines 2 to 5, the tool and the repositories of each machine."""
        d = self.data
        hosts = "127.0.0.1\tlocalhost\n" + "".join(f"{getattr(d.ips, x).ip}\t{x}\n" for x in MACHINES)
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=False)
            self.file(m, "/etc/hosts", hosts)
            if m != "laptop":
                self.file(m, "/etc/gitconfig", f"[user]\n\tname = {STUDENT.name}\n\temail = {STUDENT.email}\n"
                                               "[init]\n\tdefaultBranch = main\n")
            install_git_tool(self, m)
            install_exercises(self, m, [exercise(d).spec for machine, exercises in EXERCISES_OF.values()
                                        for exercise in exercises if machine == m])

    def _solve(self, part: str):
        """The exercises of the part as they were given, then its solutions."""
        machine, exercises = EXERCISES_OF[part]
        names = [exercise(self.data).spec["path"].rsplit("/", 1)[1] for exercise in exercises]
        restart_exercises(self, machine, names)
        for solution in SOLUTIONS[part]:
            self.cmd(machine, script_cmd(solution(self.data)), timeout=60)

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the settings, station and converter on laptop)."))
    def solve_part1(self):
        self._solve("part1")

    @sre_state(user_allowed=False, description=tr("Part 2: solution (the three tags on history, the two answers)."))
    def solve_part2(self):
        self._solve("part2")

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the five repositories of undo)."))
    def solve_part3(self):
        self._solve("part3")

    @sre_state(user_allowed=False, description=tr("Part 4: solution (blog, service and library on merge)."))
    def solve_part4(self):
        self._solve("part4")

    @sre_state(user_allowed=False, description=tr("Part 5: solution (the two branches of rewrite)."))
    def solve_part5(self):
        self._solve("part5")

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the second working tree of garden, on merge)."))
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
        g_converter, g_inventory = converter(d), inventory(d)
        g_letters, g_config, g_shop, g_thesis, g_site = letters(d), config_index(d), shop(d), thesis(d), site(d)
        g_blog, g_service, g_library, g_garden = blog(d), service(d), library(d), garden(d)
        g_atlas, g_parser = atlas(d), parser(d)
        ignored, not_ignored, second_sample = ignore_names(d)
        reference = reference_sample(d)

        # =====================================================================
        # one test per machine, registered on every pass
        # =====================================================================
        clean_home = {"HOME": "{scratch}", "XDG_CONFIG_HOME": "{scratch}/.config", "GIT_CONFIG_GLOBAL": "/dev/null",
                      "GIT_CONFIG_NOSYSTEM": "1"}
        tried = "".join(f"{name}\n" for name in (*ignored, *not_ignored, second_sample, reference))
        laptop = read_machine(self, "laptop", {
            "account": account_request(),
            "station": repo_request(STATION),
            "rules": play_request([["git", "clone", "-q", STATION, "clone"],
                                   ["input", tried, "-C", "clone", "check-ignore", "--no-index", "-v", "-n",
                                    "--stdin"]],
                                  env=clean_home),
            "converter": repo_request(CONVERTER, g_converter.history, files=["convert.py"]),
        })
        history = read_machine(self, "history", {"inventory": repo_request(INVENTORY, g_inventory.history)})
        undo = read_machine(self, "undo", {
            "letters": repo_request(LETTERS, g_letters.history),
            "config": repo_request(CONFIG, g_config.history, files=INDEX_FILES),
            "shop": repo_request(SHOP, g_shop.history),
            "thesis": repo_request(THESIS, g_thesis.history),
            "site": repo_request(SITE, g_site.history, files=list(g_site.work)),
        })
        merge = read_machine(self, "merge", {
            "blog": repo_request(BLOG, g_blog.history),
            "service": repo_request(SERVICE, g_service.history),
            "library": repo_request(LIBRARY, g_library.history),
            "garden": repo_request(GARDEN, g_garden.history, files=list(g_garden.work)),
        })
        rewrite = read_machine(self, "rewrite", {
            "atlas": repo_request(ATLAS, g_atlas.history),
            "parser": repo_request(PARSER, g_parser.history),
        })

        self.question_dummy(
            title=tr("Organisation of the lab"),
            hash="a482d74a7c37a866",
            description=tr("""
Read the **Informations** tab first: it is the course of this lab. Open a terminal on each machine; you work as
**root**, and the repositories are in the home directory. Each part has its own machine, and the parts are
independent: do them in any order.

| machine | address | repositories |
|---------|---------|--------------|
| `laptop` | {laptop} | part 1: `~/station`, `~/converter` |
| `history` | {history} | part 2: `~/inventory` |
| `undo` | {undo} | part 3: `~/letters`, `~/config`, `~/shop`, `~/thesis`, `~/site` |
| `merge` | {merge} | part 4: `~/blog`, `~/service`, `~/library`; bonus: `~/garden` |
| `rewrite` | {rewrite} | part 5: `~/atlas`, `~/parser` |

On `history`, `undo`, `merge` and `rewrite`, git already knows you as `{name}`. On `laptop` it does not: this
is the first question.

**A repository in a bad state?** On each machine, `restart-exercise NAME` (for example `restart-exercise
blog` on `merge`) puts one repository back as it was given. Yours is kept beside it, as `~/blog.1`.

**The evaluation** looks at the **result**: the commits, the branches, the tags, the files. It does not look at
the commands you typed: when two ways give the same history, both are right. Respect the names and the messages
given in the questions; the case and a final dot in a message do not count. The contents of the repositories and
the ids of the commits are those of your project only.

The editor git opens is `nano` (Ctrl-O then Enter writes, Ctrl-X leaves). For vim:
`git config --global core.editor vim`.
""").format(name=STUDENT.name, **{m: getattr(d.ips, m).ip for m in MACHINES})
            + instructor(tr("""
**For the instructor.** Each question ends with its solution, a script written for the values of this project.
The states `solve_part1` to `solve_part5` and `solve_bonus` put the repositories of one part back as they were
given, then run these scripts; `final` does it for every part and fills the form. The evaluation runs one test
per machine, a read-only tool that gives the commits, the files and the state of the working trees; the ignore
rules are tried in a temporary clone of `~/station`. The ids of the given commits are computed from the data of
the project, not read on the machines.
""")),
        )

        # =====================================================================
        # Part 1: a first repository (laptop)
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 - A first repository"))
        person = identity(d)
        self.question_dummy(
            section=self.section(0),
            title=tr("Who are you?"),
            hash="42bc7c0271eaebec",
            description=tr("""
Section @@ref:identity@@. On `laptop`, git knows nothing about you. For **all** the repositories of the account:

1. your name is `{name}` and your address is `{email}`;
2. the first branch of a new repository is called `main`.
""").format(name=person.name, email=person.email)
            + hint(tr("""
**Hint 1.** Section @@ref:identity@@ gives the three commands, and says which option concerns every repository of
the account.
"""))
            + hint(tr("""
**Hint 2.**

- The name holds a blank: put it between quotes. Without them only the first word is recorded, and git says
  nothing.
- Without `--global`, git answers `fatal: not in a git directory`, or writes the setting for one repository
  only.
- `git config --global --list` shows what is recorded, `cat ~/.gitconfig` too.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `laptop`:

```
git config --global user.name "{name}"
git config --global user.email {email}
git config --global init.defaultBranch main
```
""").format(name=person.name, email=person.email), level=3)
            + instructor(self._script(solve_identity) + tr("""
`git config --global --list` shows the three settings. A system-wide setting (`--system`) counts as well.
""")),
        )
        account = laptop["account"].get("config") or {}

        def setting(key):
            return norm((account.get(key) or [""])[-1])

        self._element("identity", 1, part1, setting("user.name") == person.name
                      and setting("user.email").lower() == person.email, tr("the name and the address"))
        self._element("default_branch", 1, part1, setting("init.defaultbranch") == "main",
                      tr("the first branch of a new repository"))

        self.question_dummy(
            section=self.section(0),
            title=tr("Two commits and what to leave out"),
            hash="74d8ea824677d326",
            description=tr("""
Sections @@ref:first@@ and @@ref:ignore@@. On `laptop`, `~/station` holds a program, its settings, samples and
files that the program produced. It is not a repository yet.

1. Make it a repository.
2. Write its `.gitignore`. Git must ignore:

    - the files whose name ends with `.{ext}`, in every directory, **except** `{reference}`;
    - every directory called `{out}`, at any depth, with all it holds.

    Everything else stays visible: a file `{ext}.txt` or `{out}.txt` for example.

3. Make a first commit, with the message `{first}`, that holds `.gitignore`, `README.md` and `station.py`, and
   nothing else.
4. Make a second commit, with the message `{second}`, that adds `settings.ini` and `{reference}`, and nothing
   else.

The evaluation clones the repository and tries your rules on names that are not listed here.
""").format(ext=d.ignored_ext, out=d.output_dir, reference=reference, first=STATION_COMMITS[0],
            second=STATION_COMMITS[1])
            + hint(tr("""
**Hint 1.** The commands, from `git init` to `git commit`, are at the top of section @@ref:first@@. The three
kinds of patterns you need are in section @@ref:ignore@@.
"""))
            + hint(tr("""
**Hint 2.**

- Write `.gitignore` **before** the first `git add`: a file already committed is no longer ignored.
- The exception comes after the rule it relaxes.
- `git status --short --untracked-files=all` lists what git would take: with the right rules, five files.
- `git check-ignore -v NAME` tells which rule ignores a name, even when no such file exists. Try `x.{ext}`,
  `a/{out}/b` and `{reference}`.
- `git add` with names, not `git add .`: the first commit takes three files only. `git show --stat` lists the
  files of the last commit; `git commit --amend` corrects it.
""").format(ext=d.ignored_ext, out=d.output_dir, reference=reference), level=2)
            + hint(tr("""
**Hint 3.** The file `~/station/.gitignore`:

```
*.{ext}
!{reference}
{out}/
```

then, in `~/station`:

```
git init
git add .gitignore README.md station.py
git commit -m "{first}"
git add settings.ini samples
git commit -m "{second}"
```
""").format(ext=d.ignored_ext, out=d.output_dir, reference=reference, first=STATION_COMMITS[0],
                  second=STATION_COMMITS[1]), level=3)
            + instructor(self._script(solve_station) + tr("""
`git add samples` takes only the reference: the other sample is ignored. The rules are read in a clone, from the
committed `.gitignore`; the two commits are looked for by their message, wherever they are in the history.
""")),
        )
        repo = Repo(laptop["station"])
        found = ignored_names(played(laptop["rules"], 1)[1]) or set()
        self._element("ignore_rules", 2, part1, set(ignored) <= found and not set(not_ignored) & found,
                      tr("the ignored names, and no other"))
        self._element("ignore_exception", 2, part1, second_sample in found and reference not in found,
                      tr("the exception to the rule"))
        given = {path: content[1] if isinstance(content, tuple) else content
                 for path, content in station_files(d).items()}
        history_of_station = list(repo.ancestors("HEAD").values())

        def committed(message, paths):
            for commit in history_of_station:
                changes = repo.changes(commit)
                if (_says(commit, message) and set(changes) == paths
                        and all(same_text(changes[p], given[p]) for p in paths if p in given)):
                    return True
            return False

        self._element("first_commit", 2, part1, committed(STATION_COMMITS[0], station_first_files()),
                      tr("the first commit and its three files"))
        self._element("second_commit", 2, part1, committed(STATION_COMMITS[1], station_second_files(d)),
                      tr("the second commit and its two files"))

        name, wrong_factor, right_factor = d.constant
        self.question_dummy(
            section=self.section(0),
            title=tr("One change out of two"),
            hash="34422080a5c217bd",
            description=tr("""
Section @@ref:hunks@@. On `laptop`, in the repository `~/converter`, the file `convert.py` holds two changes that
are not committed: the value of `{name}` was corrected ({wrong} becomes {right}), and a function `table` was
started, which is far from finished.

Commit **the correction only**, on `main`, with the message `{message}`. The function `table` stays in your file,
uncommitted.
""").format(name=name, wrong=wrong_factor, right=right_factor, message=CONVERTER_MESSAGE)
            + hint(tr("""
**Hint 1.** Section @@ref:hunks@@ shows the option of `git add` that asks for each change, and the answers.
"""))
            + hint(tr("""
**Hint 2.**

- `git diff` shows the two changes; there is nothing to edit in the file.
- After `git add -p`, `git status --short` shows `MM convert.py`: a part is in the index, a part is not.
- `git diff --staged` must show the correction alone, before you commit.
- `git commit -a` or `git commit convert.py` would take the whole file. If it is done: `git reset HEAD~1`
  takes the commit back and leaves the file as it is.
"""), level=2)
            + hint(tr("""
**Hint 3.** In `~/converter`:

```
git add -p convert.py
```

Answer `y` for the change of `{name}`, `n` for the function, then:

```
git commit -m "{message}"
```
""").format(name=name, message=CONVERTER_MESSAGE), level=3)
            + instructor(self._script(solve_converter) + tr("""
At the keyboard, `git add -p convert.py` and the answers `y`, then `n`.
""")),
        )
        repo = Repo(laptop["converter"], g_converter.history)
        tip = repo.commit("main")
        fixed = changed(g_converter.tip.files, {"convert.py": (EXECUTABLE, g_converter.fixed)})
        self._element("one_change", 2, part1, tip is not None and tip.parents == (g_converter.tip.id,)
                      and _says(tip, CONVERTER_MESSAGE) and repo.holds(tip, fixed)
                      and same_text(repo.working_text("convert.py"), g_converter.both),
                      tr("the correction committed, the rest left in the file"))

        # =====================================================================
        # Part 2: reading a history (history)
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 - Reading a history"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Who changed this?"),
            hash="57317913e11a49a5",
            description=tr("""
Sections @@ref:log@@ and @@ref:search@@. On `history`, `~/inventory` is the small program of a shop, written by
four people in about fifty commits, with the releases `{first}`, `{second}` and `{third}`.

You answer by putting a **tag** on a commit:

1. `{tag_setting}` on the commit that gave `{key}` its present value, {value}, in `settings.ini`;
2. `{tag_removal}` on the commit that deleted `{deleted}`.
""").format(first=d.releases[0], second=d.releases[1], third=d.releases[2], tag_setting=TAG_SETTING,
            key=d.setting_key, value=d.setting_value, tag_removal=TAG_REMOVAL, deleted=DELETED_FILE)
            + hint(tr("""
**Hint 1.** Section @@ref:search@@ compares four ways to ask when a line changed, and has a paragraph about
deleted files. Putting a tag on an older commit is at the end of section @@ref:log@@.
"""))
            + hint(tr("""
**Hint 2.**

- `git blame settings.ini` names the last commit that touched the line. Look at it with `git show`: did it
  change the value, or only the place of the line in the file?
- `git log -S` wants the text as it is in the file, blanks included, between quotes.
- For the deleted file, without `--` before its name, git answers `ambiguous argument`.
- `git show TAG` displays the commit you have marked: check it. A tag on the wrong commit is removed with
  `git tag -d TAG`; otherwise git answers `already exists`.
"""), level=2)
            + hint(tr("""
**Hint 3.** In `~/inventory`:

```
git log --oneline -S'{key} = {value}' -- settings.ini
git log --oneline --diff-filter=D -- {deleted}
```

Each command prints one commit; then `git tag {tag_setting} ID` and `git tag {tag_removal} ID` with the two ids.
""").format(key=d.setting_key, value=d.setting_value, deleted=DELETED_FILE, tag_setting=TAG_SETTING,
                  tag_removal=TAG_REMOVAL), level=3)
            + instructor(self._script(solve_tags) + tr("""
The value came with `{setting}` ("{setting_message}"); `{moved}` ("{moved_message}") only moved the line, and is
the one `git blame` names. The file was deleted by `{removal}` ("{removal_message}").
""").format(setting=g_inventory.setting.short, setting_message=g_inventory.setting.subject,
            moved=g_inventory.moved.short, moved_message=g_inventory.moved.subject,
            removal=g_inventory.removal.short, removal_message=g_inventory.removal.subject)),
        )
        repo = Repo(history["inventory"], g_inventory.history)
        self._element("found_setting", 2, part2, repo.points_at(TAG_SETTING, g_inventory.setting),
                      tr("the commit that set the value"))
        self._element("found_removal", 2, part2, repo.points_at(TAG_REMOVAL, g_inventory.removal),
                      tr("the commit that deleted the file"))

        answers = {"count": str(g_inventory.count), "word": d.code_word}
        form = self.question_form(
            section=self.section(0),
            title=tr("Two questions about the past"),
            hash="09f83c0ca13fa631",
            description=tr("""
Sections @@ref:log@@ and @@ref:search@@. Still in `~/inventory`, on `history`:

1. count the commits of {author} that came with the release `{last}`: those of `{last}` that `{first}` does not
   have;
2. `{deleted}` no longer exists. It held a code word, which changed several times: find the one it held **when
   the file was deleted**.

**Questions.**
""").format(author=d.counted_author, first=d.releases[1], last=d.releases[2], deleted=DELETED_FILE)
            + hint(tr("""
**Hint 1.** The ranges and the option for one author are in section @@ref:log@@; reading a file as it was in an
older commit is at the end of section @@ref:search@@.
"""))
            + hint(tr("""
**Hint 2.**

- `A..B`: the older release first. The other way round, the list is empty.
- `git log` without `--oneline` prints several lines per commit: `wc -l` would count too many.
- In the commit that deletes the file it is already gone: `git show` answers that the path does not exist. Ask
  its parent.
"""), level=2)
            + hint(tr("""
**Hint 3.** In `~/inventory`:

```
git log --oneline --author='{author}' {first}..{last} | wc -l
git log --oneline --diff-filter=D -- {deleted}
git show ID~1:{deleted}
```

where `ID` is the commit the second command prints.
""").format(author=d.counted_author, first=d.releases[1], last=d.releases[2], deleted=DELETED_FILE), level=3)
            + instructor(self._script(solve_questions) + tr("""
The former code words, `{first}` and `{second}`, are those of older versions of the file.
""").format(first=g_inventory.old_words[0], second=g_inventory.old_words[1]))
            + tr("""
- the number of commits of {author} in `{last}` and not in `{first}`: @@{{count:[0-9]+}}@@
- the code word of `{deleted}` when it was deleted: @@{{word:.+}}@@
""").format(author=d.counted_author, first=d.releases[1], last=d.releases[2], deleted=DELETED_FILE)
            + hint(tr("""
**Hint 1.**

- The number: what `wc -l` prints after the first command.
- The code word: the end of the last line of the file, after `Code word:`.
"""))
            + instructor(tr("""
**Answers.** {count}; `{word}`.
""").format(**answers)),
            cheat_answers={"final": answers, "solve_part2": answers},
        )
        self._element("answer_count", 2, part2, norm(form.get("count")) == answers["count"],
                      tr("the commits of one author between two releases"))
        self._element("answer_word", 2, part2, norm(form.get("word")).lower() == answers["word"],
                      tr("the code word of the deleted file"))

        self.question_dummy(
            section=self.section(0),
            title=tr("Which commit broke the total?"),
            hash="318ec0b18c1fc4b1",
            description=tr("""
Section @@ref:bisect@@. Still in `~/inventory`, on `history`, `./stock.py total` prints how many articles the shop
has in stock. The right answer is **{total}**: the release `{good}` gives it, `main` does not. `stock.csv` has not
changed since the beginning: the program is at fault. Between the two, a few commits do not even run: `stock.py`
stops on a syntax error, which has nothing to do with the total.

Find the **first commit that gives a wrong total** and put the tag `{tag}` on it. There are {commits} commits to
search: let `git bisect run` do it.
""").format(total=g_inventory.total, good=d.releases[2], tag=TAG_BUG,
            commits=len(g_inventory.commits) - 1 - g_inventory.commits.index(g_inventory.good))
            + hint(tr("""
**Hint 1.** Section @@ref:bisect@@: the start of a search, the table of the exit statuses, and a script that tells
"cannot be tested" from "bad".
"""))
            + hint(tr("""
**Hint 2.**

- The script runs `./stock.py total`, compares what it prints with {total}, and has three possible statuses. When
  Python stops on an error, the program prints nothing and its status is not 0: that commit cannot be tested.
- Try the script by hand first: `~/check-total; echo $?` must print 1 on `main`.
- Write it outside the repository, with `chmod +x`: otherwise git stops on `bogus exit code 126`.
- If the result is "Start the export command", your script takes the commits that do not run for bad ones.
- Put the tag, then `git bisect reset` to go back to `main`. A search that went wrong is ended the same way.
""").format(total=g_inventory.total), level=2)
            + hint(tr("""
**Hint 3.** The script `~/check-total`:

```
#!/bin/sh
total=$(./stock.py total) || exit 125
[ "$total" = {total} ]
```

then, in `~/inventory`:

```
chmod +x ~/check-total
git bisect start main {good}
git bisect run ~/check-total
git tag {tag} refs/bisect/bad
git bisect reset
```
""").format(total=g_inventory.total, good=d.releases[2], tag=TAG_BUG), level=3)
            + instructor(self._script(solve_bisect) + tr("""
The guilty commit is `{guilty}` ("{message}"). A script without the status 125 ends on `{broken}`
("{broken_message}"), the first of the commits that do not run: worth 2 points out of 6.
""").format(guilty=g_inventory.guilty.short, message=g_inventory.guilty.subject, broken=g_inventory.broken[0].short,
            broken_message=g_inventory.broken[0].subject)),
        )
        self._element("found_bug", 6, part2, 6 if repo.points_at(TAG_BUG, g_inventory.guilty)
                      else 2 if repo.points_at(TAG_BUG, g_inventory.broken[0]) else 0,
                      tr("the commit that broke the total"))

        # =====================================================================
        # Part 3: undoing (undo)
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 - Undoing"))
        self.question_dummy(
            section=self.section(0),
            title=tr("The last commit is not right"),
            hash="8d372b1baf1d09e5",
            description=tr("""
Section @@ref:commits@@. On `undo`, the last commit of `~/letters` was made too fast, and nobody has seen it yet:
its message has two spelling mistakes, and the file `{attachment}.txt`, which goes with the letter, was
forgotten.

Correct **that commit**: its message is `{message}`, it holds the letter and `{attachment}.txt`, and the history
has one commit for the letter, not two.
""").format(attachment=d.attachment, message=g_letters.message)
            + hint(tr("""
**Hint 1.** The first paragraph of section @@ref:commits@@.
"""))
            + hint(tr("""
**Hint 2.**

- Look first: `git log --stat -2` and `git status`.
- The new commit is made from the index: what must be in it has to be added before.
- `git log --oneline` must show as many commits after as before; the id of the last one has changed.
"""), level=2)
            + hint(tr("""
**Hint 3.** In `~/letters`:

```
git add {attachment}.txt
git commit --amend -m "{message}"
```
""").format(attachment=d.attachment, message=g_letters.message), level=3)
            + instructor(self._script(solve_letters) + tr("""
`git reset --soft HEAD~1`, then a new commit, gives the same result and is accepted.
""")),
        )
        repo = Repo(undo["letters"], g_letters.history)
        tip = repo.commit("main")
        same_place = tip is not None and tip.parents == (g_letters.before.id,)
        self._element("amended_message", 1, part3, same_place and _says(tip, g_letters.message),
                      tr("the message corrected"))
        self._element("amended_files", 1, part3, same_place and repo.holds(tip, g_letters.files),
                      tr("the forgotten file in the same commit"))

        staged, unstaged, restored = d.index_roles
        self.question_dummy(
            section=self.section(0),
            title=tr("Too much in the index"),
            hash="6f345f3a15f2f6c4",
            description=tr("""
Section @@ref:files@@. On `undo`, in `~/config`, the three files were changed, and `git add -A` put everything in
the index. Nothing is committed yet. Sort it out, **without committing**:

- `{staged}` is ready: its changes stay in the index;
- `{unstaged}` is not finished: its changes leave the index and stay in the file;
- `{restored}` was changed by mistake: it becomes again what it is in the last commit.
""").format(staged=staged, unstaged=unstaged, restored=restored)
            + hint(tr("""
**Hint 1.** The first three lines of the table of section @@ref:files@@.
"""))
            + hint(tr("""
**Hint 2.**

- `git status` reminds you of the command that takes a file out of the index.
- `git restore FILE` alone copies the **index** to the file: for a file whose changes are in the index, nothing
  moves.
- At the end `git status --short` shows two lines: `M` in the first column for `{staged}`, in the second one for
  `{unstaged}`.
""").format(staged=staged, unstaged=unstaged), level=2)
            + hint(tr("""
**Hint 3.** In `~/config`:

```
git restore --staged {unstaged}
git restore --staged --worktree {restored}
```
""").format(unstaged=unstaged, restored=restored), level=3)
            + instructor(self._script(solve_config) + tr("""
The older forms, `git reset HEAD {unstaged}` and `git checkout HEAD -- {restored}`, do the same.
""").format(unstaged=unstaged, restored=restored)),
        )
        repo = Repo(undo["config"], g_config.history)
        status = repo.status()
        kept = all(same_text(repo.working_text(f), g_config.edited[f]) for f in (staged, unstaged))
        self._element("index_sorted", 1, part3, kept and status.get(staged) == "M." and status.get(unstaged) == ".M",
                      tr("what is in the index and what is not"))
        self._element("file_restored", 1, part3, kept and restored not in status
                      and same_text(repo.working_text(restored), g_config.base[restored]),
                      tr("the file put back"))

        self.question_dummy(
            section=self.section(0),
            title=tr("A mistake that everybody has"),
            hash="cadf8b2d62d09a54",
            description=tr("""
Section @@ref:commits@@. On `undo`, `~/shop` is a copy of a repository the whole team uses; its commits are
**already published** (`origin/main` is on the last one; the server itself cannot be reached from here).

The commit "{message}" was a mistake: it damaged the VAT rate of `rates.ini` and deleted `delivery.txt`. Two good
commits came after it. Cancel what this commit did, on `main`, **without rewriting the history**: the published
commits all stay, and so do the changes of the two that followed.
""").format(message=g_shop.bad.subject)
            + hint(tr("""
**Hint 1.** Section @@ref:commits@@, the paragraph about commits already shared, and the rule at its end.
"""))
            + hint(tr("""
**Hint 2.**

- `git log --oneline` gives the id of the faulty commit, `git show ID` what it did.
- The command makes a new commit: an editor opens with a message ready; save and leave.
- Check: `git log --oneline` shows one more commit than before and `git status` says that your branch is ahead of
  `origin/main` by 1 commit. If it says that they have diverged, you have rewritten something:
  `restart-exercise shop`.
"""), level=2)
            + hint(tr("""
**Hint 3.** In `~/shop`, with the id that `git log --oneline` shows in front of "{message}":

```
git revert --no-edit ID
```
""").format(message=g_shop.bad.subject), level=3)
            + instructor(self._script(solve_shop) + tr("""
Correcting both files by hand in a new commit gives the same files, and is accepted. A history without the faulty
commit gives nothing, even with the right files.
""")),
        )
        repo = Repo(undo["shop"], g_shop.history)
        self._element("reverted", 4, part3, repo.contains("main", g_shop.tip) and repo.holds("main", g_shop.expected)
                      and not repo.doing, tr("the commit cancelled, the history kept"))

        self.question_dummy(
            section=self.section(0),
            title=tr("The lost chapters"),
            hash="3f547c79f46bf223",
            description=tr("""
Section @@ref:reflog@@. On `undo`, someone typed one `git reset --hard` too many in `~/thesis`: the last
{count} chapters have disappeared from `main`. Work went on, and there is a new commit since.

Bring the lost chapters back in a branch called `{branch}`, which ends on the **last** lost commit. `main` stays
where it is.
""").format(count=d.lost_chapters, branch=RESCUED)
            + hint(tr("""
**Hint 1.** Section @@ref:reflog@@ has the same accident as its example.
"""))
            + hint(tr("""
**Hint 2.**

- `git reflog` shows the newest line first. Look for the `reset` line; the state just before it is the line
  **below**.
- `git show --stat ID` tells what a commit holds, `git log --oneline ID` which commits lead to it.
- Do not move `main`: a branch made on the right commit is enough. `git log --oneline --all --graph` shows both.
"""), level=2)
            + hint(tr("""
**Hint 3.** In `~/thesis`, type `git reflog`, take the id of the line just below `reset: moving to`, then:

```
git branch {branch} ID
```
""").format(branch=RESCUED), level=3)
            + instructor(self._script(solve_thesis) + tr("""
The commit is `{lost}` ("{message}"). A branch in the right place with `main` moved gets half of the points.
""").format(lost=g_thesis.lost.short, message=g_thesis.lost.subject)),
        )
        repo = Repo(undo["thesis"], g_thesis.history)
        rescued = repo.points_at(RESCUED, g_thesis.lost)
        self._element("rescued", 4, part3, (4 if repo.contains("main", g_thesis.tip) and not repo.contains(
            "main", g_thesis.lost) else 2) if rescued else 0, tr("the lost commits found back"))

        self.question_dummy(
            section=self.section(0),
            title=tr("Drop everything, it is urgent"),
            hash="c13e591dd10a9e5a",
            description=tr("""
Section @@ref:stash@@. On `undo`, in `~/site`, you are in the middle of a page, on the branch `{topic}`:
`index.html` is modified and `{topic}.html` is new; none of it is ready for a commit. A call: the phone number of
the published site is wrong.

1. On `main`, replace `{wrong}` by `{phone}` in `contact.html`, in one commit with the message `{message}`, and
   with nothing of your unfinished page.
2. Go back to `{topic}` and find your work as you left it: the same two files, uncommitted, and nothing left in
   the stash.
""").format(topic=d.topic, wrong=g_site.wrong, phone=d.phone, message=SITE_MESSAGE)
            + hint(tr("""
**Hint 1.** The example of section @@ref:stash@@ is this very situation.
"""))
            + hint(tr("""
**Hint 2.**

- `git switch main` is refused at first: `Your local changes to the following files would be overwritten by
  checkout`.
- One of your two files is **untracked**: without the right option, the stash leaves it in the directory.
- Before committing on `main`, `git status --short` must show `contact.html` alone.
- Go back to `{topic}` **before** taking your work out of the stash.
""").format(topic=d.topic), level=2)
            + hint(tr("""
**Hint 3.** In `~/site`:

```
git stash -u
git switch main
sed -i 's/{wrong}/{phone}/' contact.html
git commit -am "{message}"
git switch {topic}
git stash pop
```
""").format(wrong=g_site.wrong, phone=d.phone, message=SITE_MESSAGE, topic=d.topic), level=3)
            + instructor(self._script(solve_site) + tr("""
A second working tree (`git worktree add`) does it as well, without touching the first one.
""")),
        )
        repo = Repo(undo["site"], g_site.history)
        tip = repo.commit("main")
        urgent = (tip is not None and tip.parents == (g_site.main.id,) and _says(tip, SITE_MESSAGE)
                  and repo.holds(tip, g_site.fixed))
        self._element("urgent_fix", 1, part3, urgent, tr("the correction on main"))
        self._element("work_found_back", 1, part3, urgent and self._untouched(repo, d.topic, g_site),
                      tr("the unfinished work found back"))

        # =====================================================================
        # Part 4: branches (merge)
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 - Branches and conflicts"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A merge that shows"),
            hash="60258249576c3e5c",
            description=tr("""
Section @@ref:merge@@. On `merge`, in `~/blog`, the branch `{branch}` is finished and `main` has not moved since it
was made. The rule of the team: a finished branch arrives on `main` with a **merge commit**, always, so that the
history shows which commits belong together.

Merge `{branch}` into `main` following this rule, then delete the branch.
""").format(branch=d.blog_branch)
            + hint(tr("""
**Hint 1.** The list of section @@ref:merge@@ says what git does by itself when `main` has not moved, and which
option changes it.
"""))
            + hint(tr("""
**Hint 2.**

- You must be on `main`: `git merge` brings the other branch into the **current** one.
- If git says `Fast-forward`, there is no merge commit: `git reset --hard HEAD~2` takes `main` back, if you have
  done nothing else.
- `git log --oneline --graph` must show two lines that join.
- `git branch -d` refuses to delete a branch that is not merged: it is a good check.
"""), level=2)
            + hint(tr("""
**Hint 3.** In `~/blog`:

```
git merge --no-ff --no-edit {branch}
git branch -d {branch}
```
""").format(branch=d.blog_branch), level=3)
            + instructor(self._script(solve_blog) + tr("""
`git merge --squash` and a fast-forward give no merge commit, and no point.
""")),
        )
        repo = Repo(merge["blog"], g_blog.history)
        merged = self._merge_of(repo, "main", g_blog) and repo.holds("main", g_blog.topic.files)
        self._element("merge_commit", 3, part4, merged, tr("a merge commit on main"))
        self._element("branch_deleted", 1, part4, merged and d.blog_branch not in repo.branches(),
                      tr("the merged branch deleted"))

        self.question_dummy(
            section=self.section(0),
            title=tr("A conflict in two files"),
            hash="aa859e5abc590848",
            description=tr("""
Section @@ref:conflicts@@. On `merge`, in `~/service`, `main` and `{branch}` have both moved, and they changed the
same places of `service.conf` and `CHANGES.md`. Merge `{branch}` into `main`. The result must keep the work of
both sides:

- in `service.conf`, the port of `main` ({port}) **and** the timeout of the branch ({timeout});
- in `CHANGES.md`, the line added by `main` and the line added by the branch, each once;
- everything else as git merges it by itself.
""").format(branch=d.service_branch, port=d.port, timeout=d.timeout)
            + hint(tr("""
**Hint 1.** Section @@ref:conflicts@@ explains the markers and gives the four steps to the end of the merge.
"""))
            + hint(tr("""
**Hint 2.**

- `git status` lists the two files under `Unmerged paths`; `git diff` shows the conflicts.
- In `service.conf` neither side is right alone: take one line from each. `--ours` or `--theirs` would lose half
  of the work.
- Remove **every** marker: `grep -n '^[<=>]\\{{7\\}}' service.conf CHANGES.md` must print nothing. Git accepts
  files that still have them.
- As long as `git status` says `You have unmerged paths` or `All conflicts fixed but you are still merging`, the
  merge is not finished. `git merge --abort` starts again.
""").format(), level=2)
            + hint(tr("""
**Hint 3.** In `~/service`, `git merge {branch}`, then the two files become:

```
{conf}```

```
{changes}```

and at the end:

```
git add service.conf CHANGES.md
git commit --no-edit
```
""").format(branch=d.service_branch, conf=g_service.resolved["service.conf"],
                  changes=g_service.resolved["CHANGES.md"]), level=3)
            + instructor(self._script(solve_service) + tr("""
The order of the two lines of `CHANGES.md` does not matter. A correction made in another commit after the merge
is accepted, and so is `main` merged into the branch first, then the branch into `main`.
""")),
        )
        repo = Repo(merge["service"], g_service.history)
        wrong = repo.differences("main", g_service.expected)
        merged = (self._merge_of(repo, "main", g_service) and not repo.doing
                  and wrong <= {"service.conf", "CHANGES.md"})
        texts = [repo.text("main", f) or "" for f in ("service.conf", "CHANGES.md")]
        merged = merged and not any(line.startswith(("<<<<<<<", "=======", ">>>>>>>"))
                                    for text in texts for line in text.splitlines())
        start = "# Changes\n\n- first version\n"
        self._element("conflict_merge", 2, part4, merged, tr("the merge finished, without a marker left"))
        self._element("conflict_settings", 2, part4, merged and "service.conf" not in wrong,
                      tr("the settings of both sides"))
        self._element("conflict_changes", 2, part4, merged
                      and any(same_text(texts[1], start + lines) for lines in (g_service.ours + g_service.theirs,
                                                                               g_service.theirs + g_service.ours)),
                      tr("the lines of both sides"))

        self.question_dummy(
            section=self.section(0),
            title=tr("One fix for an older release"),
            hash="34a3b38ac4f51cd8",
            description=tr("""
Section @@ref:pick@@. On `merge`, in `~/library`, the length of a loan was wrong; the commit "{message}" of `main`
corrects it ({days} days). The release that is in use lives on the branch `{branch}`, and needs this correction
too, but **nothing else** from `main`.

Bring this one commit to `{branch}`, with the line in its message that tells which commit it comes from.
""").format(message=g_library.fix.subject, days=d.loan_days, branch=d.release_branch)
            + hint(tr("""
**Hint 1.** Section @@ref:pick@@: the command, and the option that adds the line.
"""))
            + hint(tr("""
**Hint 2.**

- `git log --oneline main` gives the id of the commit to bring.
- Go on `{branch}` first: the copy is made on the current branch.
- Without the option, do it again: `git reset --hard HEAD~1`, then the right command.
- `git show` must end its message with `(cherry picked from commit`, and change one file.
""").format(branch=d.release_branch), level=2)
            + hint(tr("""
**Hint 3.** In `~/library`, with the id that `git log --oneline main` shows in front of "{message}":

```
git switch {branch}
git cherry-pick -x ID
```
""").format(message=g_library.fix.subject, branch=d.release_branch), level=3)
            + instructor(self._script(solve_library) + tr("""
The same change without the line that names the commit gets half of the points.
""")),
        )
        repo = Repo(merge["library"], g_library.history)
        tip = repo.commit(d.release_branch)
        picked = (tip is not None and tip.parents == (g_library.release.id,)
                  and repo.holds(tip, g_library.expected))
        self._element("picked", 4, part4, (4 if f"cherry picked from commit {g_library.fix.id}" in tip.message else 2)
                      if picked else 0, tr("the fix, alone, on the release branch"))

        # =====================================================================
        # Part 5: rewriting (rewrite)
        # =====================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 - Rewriting before sharing"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Start again from today's main"),
            hash="1703a05944db115b",
            description=tr("""
Section @@ref:rebase@@. On `rewrite`, in `~/atlas`, your branch `{branch}` has three commits that nobody has seen.
`main` has moved meanwhile. The team wants straight histories: make `{branch}` start from the present `main`, with
its three commits in the same order and with the same messages, and no merge commit. `main` does not move.
""").format(branch=d.rewrite_branch)
            + hint(tr("""
**Hint 1.** Section @@ref:rebase@@.
"""))
            + hint(tr("""
**Hint 2.**

- `git log --oneline --graph --all`, before and after, shows what moved.
- The command is typed on the branch to move, and names the branch to start from. The other way round, `main` is
  the one that moves.
- `git log --oneline main..{branch}` must list three commits, and `git log --oneline {branch}..main` nothing.
""").format(branch=d.rewrite_branch), level=2)
            + hint(tr("""
**Hint 3.** In `~/atlas`:

```
git switch {branch}
git rebase main
```
""").format(branch=d.rewrite_branch), level=3)
            + instructor(self._script(solve_atlas) + tr("""
The branch `{branch}` is the current one at the start.
""").format(branch=d.rewrite_branch)),
        )
        repo = Repo(rewrite["atlas"], g_atlas.history)
        line = repo.line(d.rewrite_branch, g_atlas.main) or []
        self._element("rebased", 4, part5, repo.points_at("main", g_atlas.main) and not repo.doing
                      and len(line) == len(g_atlas.expected)
                      and all([_says(commit, message) and repo.holds(commit, files)
                               for commit, (message, files) in zip(line, g_atlas.expected)]),
                      tr("the branch on top of main"))

        messages = [message for message, _ in g_parser.expected]
        self.question_dummy(
            section=self.section(0),
            title=tr("Seven commits that should be three"),
            hash="95a7b9b64cc84286",
            description=tr("""
Section @@ref:interactive@@. On `rewrite`, in `~/parser`, the branch `{branch}` (seven commits after `main`) does
what it must, but its history is a draft. Before sharing it, turn it into **three commits**, in this order:

1. `{first}`: the program in its final form (the commits "{add}", "wip" and "{fix}" together);
2. `{second}`: `README.md`;
3. `{third}`: the file of `tests`; the spelling mistake of the message is gone.

The two commits that add and remove a debug print disappear. The **files** at the end of the branch are the same
as before, and each of the three commits holds only its own files. `main` does not move.
""").format(branch=PARSER_BRANCH, first=messages[0], second=messages[1], third=messages[2],
            add=g_parser.topic[0].subject, fix=g_parser.topic[6].subject)
            + hint(tr("""
**Hint 1.** Section @@ref:interactive@@: the list of words, and what the order of the lines means. The three
remarks at its end help too.
"""))
            + hint(tr("""
**Hint 2.**

- `git branch backup` first. At the end, `git diff backup` must print nothing.
- `git log --stat main..{branch}` shows which files each commit touches.
- In the list, the oldest commit is at the top. Put "wip" and "{fix}" right under "{add}", then the
  documentation, then the tests.
- `fixup` drops the message of the line, `squash` asks for a message: the first is enough here.
- The new message is not typed in the list: write `reword` there, and the editor opens again for it.
- Lost? `git rebase --abort` while it runs, `git reset --hard backup` afterwards.
""").format(branch=PARSER_BRANCH, add=g_parser.topic[0].subject, fix=g_parser.topic[6].subject), level=2)
            + hint(tr("""
**Hint 3.** In `~/parser`, `git rebase -i main`; the list becomes:

```
pick {c1} {m1}
fixup {c3} {m3}
fixup {c7} {m7}
pick {c5} {m5}
reword {c2} {m2}
```

The lines of "{m4}" and "{m6}" are deleted. When the editor opens again, the message is `{third}`.
""").format(third=messages[2], **{f"c{i}": c.short for i, c in enumerate(g_parser.topic, 1)},
                  **{f"m{i}": c.subject for i, c in enumerate(g_parser.topic, 1)}), level=3)
            + instructor(self._script(solve_parser) + tr("""
At the keyboard: `git rebase -i main`, the same list with `reword` in place of the last `pick`, and no `exec` line;
the editor opens again for the message. Making the three commits by hand after `git reset --soft main` gives the
same result and is accepted. The three right messages in another order get half of the points of the messages.
""")),
        )
        repo = Repo(rewrite["parser"], g_parser.history)
        line = repo.line(PARSER_BRANCH, g_parser.base) or []
        same_end = bool(line) and repo.holds(line[-1], g_parser.tip.files) and not repo.doing
        three = same_end and len(line) == 3
        in_order = three and all([_says(c, m) for c, m in zip(line, messages)])
        any_order = three and all([any([_says(c, m) for c in line]) for m in messages])
        self._element("series_messages", 4, part5, 4 if in_order else 2 if any_order else 0,
                      tr("three commits, their messages and their order"))
        self._element("series_contents", 4, part5, three and all([repo.holds(c, files) for c, (_, files)
                                                                  in zip(line, g_parser.expected)]),
                      tr("what each commit holds"))

        # =====================================================================
        # Bonus: a second working tree (merge)
        # =====================================================================
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: two branches at the same time"),
            hash="cbd24f3c19adc6c7",
            description=tr("""
Section @@ref:worktree@@. On `merge`, `~/garden` is on the branch `{topic}`, with work in progress: `plan.md` is
modified and `ideas.txt` is new. **Nothing in this directory may move**, not even for a minute: a long program is
reading it.

But the watering limit of `main` is wrong. In a **second working tree** of the same repository, `{directory}`, on a
new branch `{branch}` that starts from `main`, replace `{wrong}` by `{limit}` in `watering.ini`, in one commit with
the message `{message}`. Leave the second working tree in place.
""").format(topic=d.garden_branch, directory=HOTFIX_DIR.replace(HOME, "~"), branch=HOTFIX_BRANCH, wrong=g_garden.wrong,
            limit=d.watering_limit, message=GARDEN_MESSAGE)
            + hint(tr("""
**Hint 1.** Section @@ref:worktree@@ has the command that makes the directory and the new branch at once.
"""))
            + hint(tr("""
**Hint 2.**

- No `git switch` and no `git stash` in `~/garden`: both change its files.
- Without the last argument, the new branch would start from the current branch, not from `main`.
- `git worktree list` shows the two directories and their branches. In the second one, git works as usual.
- A copy of the directory or a clone is another repository: it does not count.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `merge`:

```
cd ~/garden
git worktree add -b {branch} {directory} main
cd {directory}
sed -i 's/{wrong}/{limit}/' watering.ini
git commit -am "{message}"
```
""").format(branch=HOTFIX_BRANCH, directory=HOTFIX_DIR.replace(HOME, "~"), wrong=g_garden.wrong,
                  limit=d.watering_limit, message=GARDEN_MESSAGE), level=3)
            + instructor(self._script(solve_garden) + tr("""
The first working tree must still have its two uncommitted files, and an empty stash.
""")),
        )
        repo = Repo(merge["garden"], g_garden.history)
        second_tree = any(w.get("path") == HOTFIX_DIR and w.get("there")
                          and w.get("head") == f"refs/heads/{HOTFIX_BRANCH}" for w in repo.worktrees)
        untouched = self._untouched(repo, d.garden_branch, g_garden)
        tip = repo.commit(HOTFIX_BRANCH)
        self._element("second_tree", 2, bonus, second_tree and untouched,
                      tr("a second working tree, the first one untouched"), bonus=True)
        self._element("second_tree_fix", 2, bonus, second_tree and tip is not None
                      and tip.parents == (g_garden.main.id,) and _says(tip, GARDEN_MESSAGE)
                      and repo.holds(tip, g_garden.fixed), tr("the correction on its branch"), bonus=True)

    @staticmethod
    def _untouched(repo, branch, given) -> bool:
        """Whether a working tree is on *branch*, where it was, with its unfinished work and an empty stash."""
        return (repo.branch == branch and repo.points_at(branch, given.topic) and repo.stash == 0
                and set(repo.status()) == set(given.work)
                and all([same_text(repo.working_text(f), text) for f, text in given.work.items()]))

    @staticmethod
    def _merge_of(repo, branch, given) -> bool:
        """Whether *branch* has a merge commit of the given main and the given topic branch."""
        return any(sorted(c.parents) == sorted((given.main.id, given.topic.id))
                   for c in repo.ancestors(branch).values())


_TRANSLATIONS = {}
