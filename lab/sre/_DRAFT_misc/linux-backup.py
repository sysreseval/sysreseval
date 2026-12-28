"""Linux administration 6: archives and backups: tar, compression, checksums, rsync, snapshots.

Six machines on ``lan``, on the Debian 13 base image (no systemd), one theme per machine:

- ``archive``: archives to create (part 1: a ``.tar.gz`` keeping owners and modes with relative
  paths, a ``.tar.xz`` of a configuration tree, a log compressed keeping the original), graded on
  ``tar -tv`` listings compared with the trees; an encrypted archive (bonus);
- ``recover``: a given archive to restore from selectively, daily archives to search, checksums to
  verify (part 2, with a form);
- ``sync``: a stale mirror to bring up to date with ``rsync`` (part 3: deletions, exclusions, modes and
  dates kept), compared tree to tree;
- ``web`` and ``vault``: a key login from ``web`` to the account ``store`` of ``vault`` and a backup
  script, run by the grader after it adds a marker file; the marker must reach ``vault`` (part 4); the
  script run every night by cron (bonus);
- ``snap``: a new snapshot with ``rsync --link-dest`` (part 5): unchanged files share their inode with
  the previous snapshot.

Points: part 1 = 8, part 2 = 9, part 3 = 5, part 4 = 7, part 5 = 5 (34), bonus 4 (the encrypted archive,
the nightly crontab line).

Each instance draws (rule 16) the contents of the trees and the answers of part 2, the extension and the
directory part 3 leaves out of the mirror, the account of ``vault`` (with its password), the names of the two
snapshots of part 5, the passphrase and the hour of the bonus.  A project started before these draws keeps
the values that were fixed then (the defaults of ``Data``: ``*.tmp`` and ``cache/``, ``store``, ``monday`` and
``tuesday``).

Every tree is written at start by ``lib/sysadmin.py`` (``install_tree``) from ``Data``.  The state
``final`` (and one ``solve_<part>`` state per part) applies the reference solution; every question ends
with its solution, shown to the instructor only.
"""

import hashlib
import random
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Network
from typing import Dict, List

from SRE import params
from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from fakelog import fakelog_content
from ips import random_ipv4networks, random_ipv4s
from net_config import set_net_config_entry, set_ip_forward
from sysadmin import (
    LOGIN_SHELL,
    install_tree,
    lock_root_password,
    marked_cmd,
    norm,
    parse_crontab,
    parse_marked,
    parse_snapshot,
    parse_tar_listing,
    same,
    stat_cmd,
    tree_cmd,
    tree_entry,
)

default_language = "en"
tr = make_tr(default_language)

title = tr("Archives and backups: tar, compression and rsync",
           fr="Archives et sauvegardes : tar, compression et rsync")
lab_version = "1.0"
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 300
eval_before_exit = True

IMAGE = sre_docker_image("base13")
MACHINES = ("archive", "recover", "sync", "web", "vault", "snap")
WORDS = ("amber", "anchor", "aspen", "basalt", "beacon", "birch", "canyon", "cedar", "comet", "coral", "delta",
         "ember", "falcon", "fjord", "garnet", "glacier", "harbor", "heron", "indigo", "jasper", "juniper", "kestrel",
         "lagoon", "lantern", "maple", "marble", "meadow", "nebula", "nimbus", "orchid", "pebble", "quartz", "raven")
# part 1
WWW = "/srv/www"
WWW_ARCHIVE = "/backup/www.tar.gz"
APP_CONF = "/etc/app"
APP_ARCHIVE = "/backup/etc-app.tar.xz"
BIG_LOG = "/srv/logs/access.log"
SECRET = "/srv/secret"
SECRET_ARCHIVE = "/backup/secret.tar.gz.gpg"
# part 2
SITE_ARCHIVE = "/backup/site-2026-11-01.tar.gz"
SHOP_CONF = "/etc/shop/shop.conf"
EXTRA_CONF = "/etc/shop/extra.conf"
UPLOADS = "/var/www/shop/uploads"
DAILY = "/backup/daily"
CHECKED = "/srv/data"
# part 3: what the mirror leaves out (the course's examples, *.log and build/, are never drawn)
SOURCE = "/srv/data"
MIRROR = "/mnt/mirror/data"
SCRATCH_EXTS = ("tmp", "swp", "bak", "part", "temp")
CACHE_DIRS = ("cache", "spool", "scratch", "thumbs", "work")
# part 4
STORE = "store"                  # the account of the projects started before the draw
ACCOUNTS = ("store", "keeper", "depot", "saver", "stash", "copies")   # none exists in base13 1.38 (backup does)
SITE = "/var/www/site"
VAULT_DIR = "/srv/backups/web"
BACKUP_SCRIPT = "/usr/local/sbin/backup-web"
PROBE = ".sre-backup-probe"
# part 5
DOCS = "/srv/docs"
SNAP_ROOT = "/backup/snap"
SNAP_OLD, SNAP_NEW = "monday", "tuesday"   # the snapshots of the projects started before the draw
# the drawn snapshots are named by their date, two days in a row, so that the shell lists them in the order of
# time: du counts a file with several names once, under the first name it meets (measured on x07, base13 1.38:
# du -sh of thursday and friday gave the shared files to friday), and `du -sh SNAP_ROOT/*` must show the new
# snapshot small, as the course says; never the dates of the course (2026-11-30, 2026-12-01) nor the 2026-11-01
# of the archive of part 2
SNAP_FIRST_DAYS = range(3, 28)


def _rnd(d, salt: str) -> random.Random:
    return random.Random(f"{d.seed}:{salt}")


def _words(rnd: random.Random, n: int) -> str:
    return " ".join(rnd.choice(WORDS) for _ in range(n))


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _epoch(day: str, hour: int = 10) -> float:
    return datetime.fromisoformat(f"{day}T{hour:02d}:00:00").replace(tzinfo=timezone.utc).timestamp()


# ---------------------------------------------------------------------------
# the trees (deterministic from Data)
# ---------------------------------------------------------------------------


def www_files(d) -> Dict[str, tuple]:
    """``{relative path: (content, mode, owner)}`` of /srv/www."""
    rnd = _rnd(d, "www")
    files = {"index.html": (f"<h1>{_words(rnd, 3)}</h1>\n", 0o644, "www-data"),
             "about.html": (f"<p>{_words(rnd, 8)}</p>\n", 0o644, "www-data"),
             "config.php": ("<?php $db_password = '" + d.www_secret + "'; ?>\n", 0o640, "www-data"),
             "cgi-bin/stats.cgi": ("#!/bin/sh\necho stats\n", 0o750, "root"),
             "static/style.css": ("body { margin: 0 }\n", 0o644, "root")}
    for w in rnd.sample(WORDS, 4):
        files[f"static/img/{w}.svg"] = (f"<svg>{w}</svg>\n", 0o644, "root")
    return files


def app_files(d) -> Dict[str, str]:
    rnd = _rnd(d, "app")
    return {"app.conf": f"listen = {rnd.randint(8000, 8999)}\n", "db.conf": f"host = db{rnd.randint(1, 9)}\n",
            "conf.d/cache.conf": "size = 64M\n", "conf.d/logging.conf": "level = info\n"}


def big_log(d) -> str:
    content, _ = fakelog_content(count=4000, server="nginx", hostname="archive", seed=d.seed,
                                 start=datetime.fromisoformat(d.log_start), end=datetime.fromisoformat(d.log_end))
    return content


def secret_files(d) -> Dict[str, str]:
    return {"customers.csv": f"id,name\n1,{d.www_secret}\n", "salaries.csv": "id,amount\n1,4200\n"}


def site_archive_tree(d) -> Dict[str, tuple]:
    """The content of the archive of part 2: ``{relative path: (content, mode, owner)}``."""
    rnd = _rnd(d, "site")
    tree = {"etc/shop/shop.conf": (f"# shop configuration\nlisten = 8080\nsecret = {d.shop_secret}\n", 0o640, "root"),
            "etc/shop/extra.conf": ("# extra settings, old version\ncache = off\n", 0o644, "root"),
            "var/www/shop/index.php": ("<?php echo 'shop'; ?>\n", 0o644, "www-data")}
    for i, w in enumerate(rnd.sample(WORDS, 5)):
        tree[f"var/www/shop/uploads/{w}-{i}.jpg"] = (f"JPEG {w} {i}\n", 0o640, "www-data")
    return tree


def daily_archives(d) -> Dict[str, List[str]]:
    """``{archive file name: [invoice names]}``: one invoice is in one archive only."""
    rnd = _rnd(d, "daily")
    numbers = rnd.sample(range(1000, 9999), 21)
    out = {}
    for day in range(1, 8):
        out[f"day-{day}.tar.gz"] = [f"invoice-{n}.pdf" for n in numbers[(day - 1) * 3:day * 3]]
    return out


def checked_files(d) -> Dict[str, str]:
    rnd = _rnd(d, "checked")
    return {f"{w}.csv": f"id,value\n1,{rnd.randint(1, 999)}\n2,{rnd.randint(1, 999)}\n" for w in rnd.sample(WORDS, 6)}


def sync_source(d) -> Dict[str, str]:
    rnd = _rnd(d, "sync")
    files = {}
    for sub in ("", "reports/", "reports/2025/", "img/"):
        for w in rnd.sample(WORDS, 3):
            files[f"{sub}{w}.dat"] = f"{_words(rnd, 6)}\n"
    files.update({f"tmp-{w}.{d.scratch_ext}": "scratch\n" for w in rnd.sample(WORDS, 2)})
    files.update({f"{d.cache_dir}/{w}.bin": "cached\n" for w in rnd.sample(WORDS, 2)})
    return files


def left_out(d, path: str) -> bool:
    """Whether part 3 leaves *path* (relative to the source) out of the mirror."""
    return path.endswith(f".{d.scratch_ext}") or path == d.cache_dir or path.startswith(f"{d.cache_dir}/")


def sync_wanted(d) -> Dict[str, str]:
    return {p: c for p, c in sync_source(d).items() if not left_out(d, p)}


def site_files(d) -> Dict[str, str]:
    rnd = _rnd(d, "website")
    return {f"{sub}{w}.html": f"<p>{_words(rnd, 5)}</p>\n" for sub in ("", "blog/", "blog/2025/")
            for w in rnd.sample(WORDS, 3)}


def docs_files(d) -> Dict[str, str]:
    rnd = _rnd(d, "docs")
    return {f"{sub}{w}.md": f"# {w}\n{_words(rnd, 10)}\n" for sub in ("", "guides/", "specs/")
            for w in rnd.sample(WORDS, 3)}


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    seed: int = 0
    www_secret: str = ""
    shop_secret: str = ""
    member_day: str = ""          # the date of shop.conf in the archive of part 2
    invoice: str = ""
    invoice_archive: str = ""
    corrupted: str = ""
    obsolete: str = ""
    outdated: str = ""
    store_password: str = ""
    changed_doc: str = ""
    new_doc: str = ""
    passphrase: str = ""
    cron_hour: int = 0
    log_start: str = ""
    log_end: str = ""
    # the draws of rule 16 (2026-12-19); the defaults are the values fixed before, kept by running projects
    scratch_ext: str = "tmp"
    cache_dir: str = "cache"
    store_account: str = STORE
    snap_old: str = SNAP_OLD
    snap_new: str = SNAP_NEW

    @classmethod
    def generate(cls):
        d = cls()
        d.seed = random.randint(1, 10 ** 9)
        rnd = random.Random(d.seed)
        d.scratch_ext = random.choice(SCRATCH_EXTS)
        d.cache_dir = random.choice(CACHE_DIRS)
        d.www_secret = secrets.token_hex(6)
        d.shop_secret = secrets.token_hex(6)
        d.member_day = f"2026-10-{rnd.randint(10, 28):02d}"
        archives = daily_archives(d)
        d.invoice_archive = rnd.choice(sorted(archives))
        d.invoice = rnd.choice(archives[d.invoice_archive])
        d.corrupted = rnd.choice(sorted(checked_files(d)))
        d.obsolete = f"{rnd.choice(WORDS)}-old.dat"
        d.outdated = rnd.choice(sorted(sync_wanted(d)))
        d.store_password = f"{rnd.choice(WORDS).title()}-{rnd.randint(1000, 9999)}!"
        docs = sorted(docs_files(d))
        d.changed_doc, d.new_doc = rnd.sample(docs, 2)
        d.passphrase = f"{rnd.choice(WORDS)}-{rnd.choice(WORDS)}-{rnd.randint(10, 99)}"
        d.cron_hour = rnd.randint(1, 4)
        today = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
        d.log_start = (today - timedelta(days=1)).isoformat()
        d.log_end = (today - timedelta(minutes=1)).isoformat()
        d.nets.lan = random_ipv4networks(masks=24, from_private_network=True,
                                         exclude=[IPv4Network("10.0.0.0/16"), IPv4Network("172.17.0.0/16")])[0]
        (d.ips.archive, d.ips.recover, d.ips.sync, d.ips.web, d.ips.vault,
         d.ips.snap) = random_ipv4s(d.nets.lan, 6)
        d.store_account = random.choice(ACCOUNTS)
        day = random.choice(SNAP_FIRST_DAYS)
        d.snap_old, d.snap_new = f"2026-11-{day:02d}", f"2026-11-{day + 1:02d}"
        return d


def archive_entries(d) -> list:
    entries = [tree_entry(WWW, "dir", mode=0o755), tree_entry(f"{WWW}/cgi-bin", "dir", mode=0o750),
               tree_entry("/backup", "dir", mode=0o700)]
    for path, (content, mode, owner) in www_files(d).items():
        entries.append(tree_entry(f"{WWW}/{path}", content=content, mode=mode, owner=owner, age_days=20))
    for path, content in app_files(d).items():
        entries.append(tree_entry(f"{APP_CONF}/{path}", content=content, mode=0o640, age_days=30))
    entries.append(tree_entry(BIG_LOG, content=big_log(d), mode=0o640, group="adm"))
    for path, content in secret_files(d).items():
        entries.append(tree_entry(f"{SECRET}/{path}", content=content, mode=0o600))
    return entries


RESTORE_BUILD = "/var/tmp/sre-site"


def recover_entries(d) -> list:
    entries = [tree_entry("/backup", "dir", mode=0o700)]
    for path, (content, mode, owner) in site_archive_tree(d).items():
        stamp = _epoch(d.member_day, 14) if path == "etc/shop/shop.conf" else _epoch("2026-10-30")
        entries.append(tree_entry(f"{RESTORE_BUILD}/site/{path}", content=content, mode=mode, owner=owner, mtime=stamp))
    for name, invoices in daily_archives(d).items():
        for invoice in invoices:
            entries.append(tree_entry(f"{RESTORE_BUILD}/{name[:-7]}/invoices/{invoice}", content=f"%PDF {invoice}\n"))
    # the current state: shop.conf damaged, extra.conf changed since the backup, the uploads lost
    entries.append(tree_entry(SHOP_CONF, content="CORRUPTED\x00\x00 garbage\n", mode=0o640))
    entries.append(tree_entry(EXTRA_CONF, content=current_extra(d), mode=0o644))
    entries.append(tree_entry("/var/www/shop/index.php", content="<?php echo 'shop'; ?>\n", owner="www-data"))
    files = checked_files(d)
    sums = "".join(f"{_sha(c)}  {name}\n" for name, c in sorted(files.items()))
    for name, content in files.items():
        entries.append(tree_entry(f"{CHECKED}/{name}", content=content + ("damaged\n" if name == d.corrupted else "")))
    entries.append(tree_entry(f"{CHECKED}/SHA256SUMS", content=sums))
    return entries


def current_extra(d) -> str:
    return f"# extra settings, changed after the backup\ncache = on\ntoken = {d.shop_secret[::-1]}\n"


def recover_build_cmd(d) -> str:
    parts = [f"tar -czpf {SITE_ARCHIVE} -C {RESTORE_BUILD}/site etc var", f"mkdir -p {DAILY}"]
    for name in daily_archives(d):
        parts.append(f"tar -czf {DAILY}/{name} -C {RESTORE_BUILD}/{name[:-7]} invoices")
    parts.append(f"rm -rf {RESTORE_BUILD}")
    return " && ".join(parts)


def sync_entries(d) -> list:
    rnd = _rnd(d, "sync-entries")
    entries = []
    for path, content in sync_source(d).items():
        entries.append(tree_entry(f"{SOURCE}/{path}", content=content, mode=rnd.choice((0o644, 0o640, 0o600)),
                                  age_days=rnd.randint(1, 50)))
    # the stale mirror: an old version of one file, a file deleted since, half of the others missing
    wanted = sorted(sync_wanted(d))
    for path in wanted[::2]:
        if path != d.outdated:
            entries.append(tree_entry(f"{MIRROR}/{path}", content=sync_source(d)[path], age_days=60))
    entries.append(tree_entry(f"{MIRROR}/{d.outdated}", content="an old version\n", age_days=90))
    entries.append(tree_entry(f"{MIRROR}/{d.obsolete}", content="deleted from the source long ago\n", age_days=120))
    return entries


def web_entries(d) -> list:
    return [tree_entry(f"{SITE}/{p}", content=c, age_days=5) for p, c in site_files(d).items()]


def snap_entries(d) -> list:
    entries = []
    for path, content in docs_files(d).items():
        if path == d.changed_doc:
            entries.append(tree_entry(f"{DOCS}/{path}", content=content + "a change of today\n", age_days=0.2))
            entries.append(tree_entry(f"{SNAP_ROOT}/{d.snap_old}/{path}", content=content, mtime=_epoch("2026-11-02")))
        elif path == d.new_doc:
            entries.append(tree_entry(f"{DOCS}/{path}", content=content, age_days=0.3))
        else:
            for root in (DOCS, f"{SNAP_ROOT}/{d.snap_old}"):
                entries.append(tree_entry(f"{root}/{path}", content=content, mtime=_epoch("2026-11-02")))
    return entries


def snap_expected(d) -> Dict[str, str]:
    return {p: (c + "a change of today\n" if p == d.changed_doc else c) for p, c in docs_files(d).items()}


def backup_script(d) -> str:
    return (f"#!/bin/sh\n# backup-web: the site to the vault\n"
            f"rsync -a --delete {SITE}/ {d.store_account}@vault:{VAULT_DIR}/\n")


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "archive": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightyellow"},
        "recover": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightyellow"},
        "sync": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightblue"},
        "web": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightgreen"},
        "vault": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightgrey"},
        "snap": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightblue"},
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
            + info_subtitle(tr("What a backup must do"), tag="backup")
            + tr("""

A backup is worth what its **restoration** is worth. A few rules:

- **3-2-1**: three copies, on two kinds of media, one of them **elsewhere** (another machine, another
  building): a copy on the same disk dies with it, and a copy writable by the server dies with a
  ransomware;
- keep the **metadata**: owners, groups, modes, dates, links; a restored tree whose files all belong
  to root is broken;
- keep several **versions** (yesterday, last week, last month): a mistake is often noticed late;
- **check** the copies (checksums, test restorations), and **protect** them (encryption when they
  leave the machine, rights);
- automate everything (cron, timers) and watch that it runs.
""")
            + info_subtitle(tr("tar"), tag="tar")
            + tr("""

`tar` gathers a tree into one file (an **archive**), with its metadata:

| command | what it does |
|---------|--------------|
| `tar -czf out.tar.gz dir` | creates (`c`) a gzip-compressed (`z`) archive (`f` the file) of `dir` |
| `tar -cJf out.tar.xz dir`, `tar -cjf out.tar.bz2 dir`, `tar --zstd -cf out.tar.zst dir` | xz, bzip2, zstd |
| `tar -czf out.tar.gz -C /home projects` | changes to `/home` first: the members are named `projects/...` |
| `tar -tvf file` | lists (`t`) with details (`v`): mode, owner/group, size, date, name |
| `tar -xf file` | extracts into the current directory (`-C dir` elsewhere) |
| `tar -xf file path/in/archive` | extracts only these members (names as `tar -t` shows them) |
| `tar -xpf file` | keeps the modes (`p`, the default for root); root also restores the owners |

When it **creates** an archive, tar always records the owners, the groups and the modes: `-p` and
being root only matter when it **extracts**.

Member names are **relative**: given `/etc/nginx`, tar stores `etc/nginx/...` and says so
(``tar: Removing leading `/' from member names``). Extracting therefore writes **under the current
directory**: `cd /` (or `-C /`) to put files back in place, and extract only what you need. `tar` reads
the compression of an archive by itself when extracting or listing.
""")
            + info_subtitle(tr("Compression"), tag="compression")
            + tr("""

| tool | speed | size | extension | keep the original |
|------|-------|------|-----------|-------------------|
| `gzip` | fast | good | `.gz` | `gzip -k file` |
| `bzip2` | slow | better | `.bz2` | `bzip2 -k file` |
| `xz` | slow | best | `.xz` | `xz -k file` |
| `zstd` | very fast | good to best | `.zst` | `zstd file` (always keeps it) |

Without `-k`, `gzip file` replaces `file` by `file.gz`; `gunzip file.gz` (or `gzip -d`) does the
reverse. `zcat`, `xzcat`, `zstdcat` print the content; `gzip -t`, `xz -t` test a file; `gzip -l` shows
the ratio. `file name` tells the format of a file whatever its name.
""")
            + info_subtitle(tr("Checksums and encryption"), tag="checksums")
            + tr("""

A **checksum** identifies a content: the same file always gives the same sum, a changed byte changes
it completely.

```
sha256sum *.csv > SHA256SUMS        # record
sha256sum -c SHA256SUMS             # check: OK or FAILED for each file
sha256sum -c --quiet SHA256SUMS     # only the failures
```

A copy that leaves the machine should be **encrypted**. With a passphrase (symmetric encryption):

```
tar -czf - -C /home projects | gpg --batch --yes --pinentry-mode loopback --passphrase 'the passphrase' -c -o projects.tar.gz.gpg
gpg --batch --pinentry-mode loopback --passphrase 'the passphrase' -d projects.tar.gz.gpg | tar -tzf -
```

`-` as a file name means the standard output or input: tar writes the archive into the pipe. `-c`
encrypts with a passphrase, `-o` names the output; `--yes` lets gpg replace an output file that
exists (without it a second run stops with `File exists`).
""")
            + info_subtitle(tr("rsync"), tag="rsync")
            + tr("""

`rsync` copies a tree and, the next times, only what changed:

```
rsync -a [--delete] [--exclude PATTERN]... SRC/ DST/
```

For example:

```
rsync -a --delete --exclude '*.log' --exclude 'build/' /home/projects/ /mnt/usb/projects/
rsync -a --delete /home/projects/ backup@nas:/srv/backups/projects/   # to another machine, over ssh
rsync -an --delete --itemize-changes SRC/ DST/                          # -n: only show what would change
```

- `-a` (archive) keeps the tree, the symbolic links, the modes, the owners (as root), the dates; not
  the hard links (`-H`), the ACLs (`-A`) nor the extended attributes (`-X`); `-v` lists the files, `-z`
  compresses on the network, `--progress`;
- the **trailing slash** of the source matters: `src/` copies the **content** of `src`, `src` copies
  the directory itself (it becomes `dst/src/`);
- `--delete` removes from the destination what is no longer in the source: a mirror; without it the
  old files stay forever (and with it, a file deleted by mistake disappears from the copy at the next
  run: keep versions);
- an `--exclude` pattern without a leading `/` matches a name **at any depth** (`*.log` everywhere,
  `build/` every directory named `build`); a leading `/` anchors it at the top of the transfer
  (`/build/`), a trailing `/` makes it match directories only.
""")
            + info_subtitle(tr("Remote backups with ssh"), tag="remote")
            + tr("""

A backup that runs at night cannot type a password: the machine that sends uses an **ssh key**.

```
ssh-keygen -t ed25519 -N '' -f ~/.ssh/id_ed25519     # a key without passphrase, for an automatic job
ssh-copy-id USER@HOST                                # installs the public key (asks the password once)
ssh USER@HOST true                                   # no password asked any more
```

For example `ssh-copy-id backup@nas`, then `ssh backup@nas true`. Then a script in `/usr/local/sbin/`,
executable, with absolute paths, and a crontab line (`30 23 * * * /usr/local/sbin/backup-projects`).
Restrict what the key may do on the destination (`command=...` or `restrict` in `authorized_keys`), and
make the account of the destination unable to delete the old copies when you can (let the backup
server pull the data, or keep snapshots on the backup server itself).
""")
            + info_subtitle(tr("Snapshots with hard links"), tag="snapshots")
            + tr("""

Keeping a full copy per day costs a lot. `rsync --link-dest` creates a new full tree in which every
file **unchanged** since the previous snapshot is a **hard link** to it: it takes no space, and each
snapshot still looks complete (deleting an old one never damages the others).

```
rsync -a --link-dest=PREVIOUS SRC/ NEW/
```

For example:

```
rsync -a --link-dest=/backup/projects/2026-11-30 /home/projects/ /backup/projects/2026-12-01/
ls -li /backup/projects/*/notes.txt     # the same inode number: one file, two names
du -sh /backup/projects/*               # the second snapshot takes only the changes
```

A file is linked only when its content, mode, owner and date are the same: copy with `-a`. The path of
`--link-dest` is absolute, or relative to the **destination**.
""")
            + info_subtitle(tr("More metadata, increments, pulling (going further)"), tag="further")
            + tr("""

- `rsync -aHAX` keeps, beyond `-a`, the hard links, the ACLs and the extended attributes;
  `tar --acls --xattrs` records the ACLs and extended attributes (give the options again when
  extracting).
- Restoring on **another system**, whose accounts have other numbers: `tar --numeric-owner` and
  `rsync --numeric-ids` keep the numbers of the owners instead of matching them by name.
- An **incremental** tar archive stores only what changed since the previous run:
  `tar --listed-incremental=/backup/projects.snar -czf /backup/projects-1.tar.gz -C /home projects`
  (the first run, with a new `.snar` file, archives everything). To restore, extract the archives in
  order with `--listed-incremental=/dev/null`: the files deleted in between disappear again.
- **Pull** rather than push: the backup server connects to the machines and fetches their data
  (`rsync -a root@srv:/home/projects/ /srv/backups/srv/projects/`); a compromised machine then holds no
  key that reaches its backups.
""")
            + info_subtitle(tr("Quick reference"), tag="ref")
            + tr("""

| goal | command |
|------|---------|
| archive a directory under its own name | `tar -czf OUT.tar.gz -C PARENT NAME` |
| list an archive with details | `tar -tvf FILE` |
| extract some members in place | `tar -xpf FILE -C / path/in/archive` |
| compress keeping the original | `gzip -k FILE` |
| check checksums | `sha256sum -c SUMS` |
| mirror a tree | `rsync -a --delete SRC/ DST/` |
| exclude | `--exclude PATTERN` (at any depth; `/PATTERN` at the top only) |
| to another machine | `rsync -a SRC/ user@host:DST/`, key with `ssh-keygen` + `ssh-copy-id` |
| a snapshot | `rsync -a --link-dest=PREVIOUS SRC/ NEW/` |
| encrypt | `gpg -c`, decrypt `gpg -d` |
""")
        )

    # -- states ------------------------------------------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
            lock_root_password(self, m)
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=False)
            self.file(m, "/etc/hosts", "127.0.0.1\tlocalhost\n"
                      + "".join(f"{getattr(d.ips, x).ip}\t{x}\n" for x in MACHINES))
        install_tree(self, "archive", archive_entries(d), name="archive")
        install_tree(self, "recover", recover_entries(d), name="recover")
        self.cmd("recover", recover_build_cmd(d), step=2)
        install_tree(self, "sync", sync_entries(d), name="sync")
        install_tree(self, "web", web_entries(d), name="web")
        install_tree(self, "snap", snap_entries(d), name="snap")
        # vault: sshd, the account store with its password and its directory
        account = d.store_account
        self.cmd("vault", f"useradd -m -s /bin/bash {account} && echo '{account}:{d.store_password}' | chpasswd && "
                          f"install -d -o {account} -g {account} -m 750 {VAULT_DIR}")
        self.cmd("vault", "mkdir -p /run/systemd/system && rm -f /etc/ssh/ssh_host_* && ssh-keygen -A >/dev/null && "
                          "systemctl start ssh >/dev/null 2>&1; true")

    # the reference solution, one state per part (final applies all of them)

    def _solve_part1(self):
        self.cmd("archive", f"tar -czpf {WWW_ARCHIVE} -C /srv www && tar -cJf {APP_ARCHIVE} -C / etc/app && "
                            f"gzip -kf {BIG_LOG}")

    def _solve_part2(self):
        self.cmd("recover", f"tar -xpzf {SITE_ARCHIVE} -C / etc/shop/shop.conf var/www/shop/uploads")

    def _solve_part3(self):
        d = self.data
        self.cmd("sync", f"rsync -a --delete --exclude '*.{d.scratch_ext}' --exclude '{d.cache_dir}/' {SOURCE}/ "
                         f"{MIRROR}/")

    def _solve_part4(self):
        d = self.data
        self.cmd("web", "rm -f /root/.ssh/id_ed25519 /root/.ssh/id_ed25519.pub; mkdir -p -m 700 /root/.ssh && "
                        "ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519 && "
                        "ssh-keyscan -t ed25519 vault > /root/.ssh/known_hosts 2>/dev/null")
        self.file("web", "/tmp/.sre-askpass", f"#!/bin/sh\necho '{d.store_password}'\n", permissions=0o700)
        self.cmd("web", f"SSH_ASKPASS=/tmp/.sre-askpass SSH_ASKPASS_REQUIRE=force setsid ssh-copy-id -i "
                        f"/root/.ssh/id_ed25519.pub {d.store_account}@vault >/dev/null 2>&1; rm -f /tmp/.sre-askpass",
                 step=2)
        self.file("web", BACKUP_SCRIPT, backup_script(d), permissions=0o755, step=2)
        self.cmd("web", BACKUP_SCRIPT, step=3)

    def _solve_part5(self):
        d = self.data
        self.cmd("snap", f"rsync -a --link-dest={SNAP_ROOT}/{d.snap_old} {DOCS}/ {SNAP_ROOT}/{d.snap_new}/")

    def _solve_bonus(self):
        d = self.data
        self.cmd("archive", f"tar -czf - -C /srv secret | gpg --batch --yes --pinentry-mode loopback --passphrase "
                            f"'{d.passphrase}' -c -o {SECRET_ARCHIVE}")
        self.cmd("web", f"echo '0 {d.cron_hour} * * * {BACKUP_SCRIPT}' | crontab -")

    @sre_state(user_allowed=False, description=tr("Part 1: solution (three archives).",
                                                  fr="Partie 1 : solution (trois archives)."))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Part 2: solution (selective restoration; form filled).",
                                                  fr="Partie 2 : solution (restauration sélective ; formulaire rempli)."))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the mirror synchronised).",
                                                  fr="Partie 3 : solution (le miroir synchronisé)."))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False, description=tr("Part 4: solution (key login, the backup script).",
                                                  fr="Partie 4 : solution (connexion par clé, le script de sauvegarde)."))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Part 5: solution (a snapshot with hard links).",
                                                  fr="Partie 5 : solution (un instantané avec des liens physiques)."))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (an encrypted archive, the backup in cron).",
                                                  fr="Bonus : solution (une archive chiffrée, la sauvegarde dans cron)."))
    def solve_bonus(self):
        self._solve_bonus()

    @sre_state(user_allowed=False, description=tr("Reference solution: every part and the bonus, forms filled.",
                                                  fr="Solution de référence : toutes les parties et le bonus, formulaires remplis."))
    def final(self):
        self._solve_part1()
        self._solve_part2()
        self._solve_part3()
        self._solve_part4()
        self._solve_part5()
        self._solve_bonus()


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme=net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def _element(self, name, points, part, ok, description, bonus=False, scope=params.BOTH_EVAL_SCOPE):
        self.add_grade_element(title=no_tr(name), max_grade=points, grade_part=part, grade=points * int(bool(ok)),
                               description=description, bonus=bonus, scope=scope)

    def grade(self):
        d = self.get_data()

        # ---------------------------------------------------------------------
        # the commands (every test registered on every pass)
        # ---------------------------------------------------------------------
        archive = parse_marked(self.test("archive", marked_cmd({
            "www_test": f"gzip -t {WWW_ARCHIVE}",
            "www": f"tar -tvzf {WWW_ARCHIVE}",
            "app_test": f"xz -t {APP_ARCHIVE}",
            "app": f"tar -tvJf {APP_ARCHIVE}",
            "gz": f"zcat {BIG_LOG}.gz | sha256sum; sha256sum < {BIG_LOG}",
            "secret": f"gpg --batch --pinentry-mode loopback --passphrase '{d.passphrase}' -d {SECRET_ARCHIVE} "
                      f"2>/dev/null | tar -tzf -",
        }), allow_error=True)[0])
        recovered = parse_snapshot(self.test("recover", stat_cmd(
            [SHOP_CONF, EXTRA_CONF, UPLOADS] + [f"/{p}" for p in site_archive_tree(d) if p.startswith("var/www/shop/up")],
            hashes=True), allow_error=True)[0])
        sync = parse_marked(self.test("sync", marked_cmd({
            "mirror": tree_cmd(MIRROR, hashes=True),
            "source": tree_cmd(SOURCE, hashes=True),
        }), allow_error=True)[0])
        probe = self.test("web", f"date +%s%N > {SITE}/{PROBE} && cat {SITE}/{PROBE} && "
                                 f"timeout 30 {BACKUP_SCRIPT} </dev/null >/dev/null 2>&1; echo rc=$?; "
                                 f"rm -f {SITE}/{PROBE}", timeout=45, allow_error=True)[0]
        web = parse_marked(self.test("web", marked_cmd({
            "login": f"timeout 15 ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new "
                     f"{d.store_account}@vault true",
            "crontab": "crontab -l",
        }), timeout=30, allow_error=True)[0])
        vault = parse_marked(self.test("vault", marked_cmd({
            "probe": f"cat {VAULT_DIR}/{PROBE}",
            "tree": tree_cmd(VAULT_DIR, hashes=True),
        }), step=2, allow_error=True)[0])
        snap = parse_marked(self.test("snap", marked_cmd({
            "new": tree_cmd(f"{SNAP_ROOT}/{d.snap_new}", hashes=True),
            "old": tree_cmd(f"{SNAP_ROOT}/{d.snap_old}", hashes=False),
        }), allow_error=True)[0])

        # ---------------------------------------------------------------------
        self.question_dummy(
            title=tr("Organisation of the lab"),
            hash="5cda0fd8fda43315",
            description=tr("""
Read the **Informations** tab first: it is the course of this lab (tar, compression, checksums,
rsync, ssh keys, snapshots). Open a terminal on the machines.

**Logging in.** A terminal asks for a login: type `admin`, then the password `admin` (nothing is shown while
you type it). You work as the ordinary user `admin`, and `sudo` gives you the rights of root when a command
needs them (the usual sign: `Permission denied`). It asks for the password of `admin`:

- `sudo command` runs one command as root;
- `sudo -i` opens a **root shell**: the prompt ends with `#` instead of `$`, and `exit` closes it.

In `sudo command > file`, your own shell opens the file, without the rights of root: use a root shell for
that. A backup reads the files of everybody and puts back their owners, which only root may do: do the work
of this lab in a root shell. Nobody can log in as root here: its password is locked.

| machine | address | parts | what is there |
|---------|---------|-------|---------------|
| `archive` | {archive} | 1, bonus | a web site in `{www}`, a configuration in `{app}`, a big log |
| `recover` | {recover} | 2 | archives in `/backup`, a damaged configuration |
| `sync` | {sync} | 3 | data in `{source}`, an old mirror in `{mirror}` |
| `web` | {web} | 4, bonus | a site in `{site}` to back up to `vault` |
| `vault` | {vault} | 4 | the backup server: the account `{store}`, password `{password}` |
| `snap` | {snap} | 5 | documents in `{docs}`, last snapshot in `{snaps}/{old}` |

The parts can be done in any order. To check part 4, each evaluation adds a file `{probe}` to
`{site}` on `web`, runs your backup script, and looks for the file on `vault` (then removes it from
`web`). Use the evaluation button to see your progress.
""").format(archive=d.ips.archive.ip, www=WWW, app=APP_CONF, recover=d.ips.recover.ip, sync=d.ips.sync.ip,
            source=SOURCE, mirror=MIRROR, web=d.ips.web.ip, site=SITE, vault=d.ips.vault.ip, store=d.store_account,
            password=d.store_password, snap=d.ips.snap.ip, docs=DOCS, snaps=SNAP_ROOT, old=d.snap_old, probe=PROBE)
            + instructor(tr("""
**For the instructor.** Each question ends with its solution, computed for the values of this
project. The state `final` applies every part and the bonus and fills the form; `solve_part1` to
`solve_part5` and `solve_bonus` do it one part at a time (the key of part 4 is installed with
`ssh-copy-id` and an askpass script holding the password of `{store}`). The grading reads, on `archive`,
the listings `tar -tv` of the two archives (after `gzip -t` / `xz -t`), the checksums of the log and of
its `.gz`, and the encrypted archive opened with the passphrase; on `recover`, the checksums, owners and
modes of the restored files; on `sync`, both trees (contents, modes, dates); on `web`, the probe file it
adds to `{site}` before running `{script}`, `ssh {store}@vault true` and the crontab of root; on
`vault`, that probe and the tree of `{vault_dir}`; on `snap`, both snapshots (contents and inode numbers).
""").format(store=d.store_account, site=SITE, script=BACKUP_SCRIPT, vault_dir=VAULT_DIR)),
        )

        # =====================================================================
        # Part 1: archives
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 - Archives and compression"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Creating archives"),
            hash="885ce0bc8960ff02",
            description=tr("""
Sections @@ref:tar@@ and @@ref:compression@@. On `archive`:

1. create `{www_archive}`, a gzip-compressed tar archive of the site `{www}` whose members are named
   `www/...` (not `/srv/www/...` nor `srv/www/...`), keeping the owners and the modes of the files;
2. create `{app_archive}`, an xz-compressed archive of `{app}` (its members named `etc/app/...`);
3. compress the log `{log}` with gzip, **keeping** the original file.

Check each archive with `tar -tvf`.
""").format(www_archive=WWW_ARCHIVE, www=WWW, app_archive=APP_ARCHIVE, app=APP_CONF, log=BIG_LOG)
            + hint(tr("""
**Hint 1.** The first table of section @@ref:tar@@ has the letter of each compression and the use of
`-C`; how to compress without losing the original is in the last column of the table of section
@@ref:compression@@.
"""))
            + hint(tr("""
**Hint 2.**

- The members get the names you give on the command line: go to the right directory with `-C`, then name
  what you archive from there. In the list of `tar -tvf`, every name must start with `www/`, or with
  `etc/app/`.
- tar compresses according to its **letter**, not to the name of the file: without it, `gzip -t` answers
  `not in gzip format`.
- `gzip` alone removes the original. If `{log}` is gone, `gunzip` on the `.gz` file brings it back.
""").format(log=BIG_LOG), level=2)
            + hint(tr("""
**Hint 3.** On `archive`, in a root shell (`sudo -i`):

```
tar -czf {www_archive} -C /srv www
tar -cJf {app_archive} -C / etc/app
gzip -k {log}
```
""").format(www_archive=WWW_ARCHIVE, app_archive=APP_ARCHIVE, log=BIG_LOG), level=3)
            + instructor(tr("""
**Solution.** In a root shell (`sudo -i`):

```
tar -czf {www_archive} -C /srv www
tar -cJf {app_archive} -C / etc/app
gzip -k {log}
```

tar always records the owners and the modes when it creates an archive (`-p` and root matter when
extracting).
""").format(www_archive=WWW_ARCHIVE, app_archive=APP_ARCHIVE, log=BIG_LOG)),
        )
        members = {m.name: m for m in parse_tar_listing(archive.get("www", ("", 1))[0])}
        expected = www_files(d)
        www_valid = archive.get("www_test", ("", 1))[1] == 0
        complete = www_valid and all(f"www/{p}" in members for p in expected) \
            and all(n == "www" or n.startswith("www/") for n in members)
        self._element("www_archive", 2, part1, complete, tr("the site archived with relative paths"))
        kept = complete and all(members[f"www/{p}"].mode == mode and members[f"www/{p}"].owner == owner
                                for p, (_, mode, owner) in expected.items())
        self._element("www_metadata", 2, part1, kept, tr("owners and modes kept"))
        app_members = {m.name for m in parse_tar_listing(archive.get("app", ("", 1))[0])}
        app_ok = archive.get("app_test", ("", 1))[1] == 0 and all(f"etc/app/{p}" in app_members for p in app_files(d)) \
            and all(n == "etc/app" or n.startswith("etc/app/") for n in app_members)
        self._element("xz_archive", 2, part1, app_ok, tr("the configuration in an xz archive"))
        sums = archive.get("gz", ("", 1))[0].split()
        log_sha = _sha(big_log(d))
        self._element("gzip_keep", 2, part1, len(sums) >= 4 and sums[0] == log_sha and sums[2] == log_sha,
                      tr("the log compressed, the original kept"))

        # =====================================================================
        # Part 2: restoring and checking
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 - Restoring and checking"))
        q2_answers = {"invoice": d.invoice_archive, "corrupted": d.corrupted, "date": d.member_day}
        q2 = self.question_form(
            section=self.section(0),
            title=tr("Restoring and checking"),
            hash="5aceb40917a9dc04",
            description=tr("""
Sections @@ref:tar@@ and @@ref:checksums@@. On `recover`:

1. `{shop_conf}` is damaged: put back the version of the archive `{site}`, in place, **without**
   touching the other files of `/etc/shop` (`{extra}` was changed since the backup and must stay as it
   is now);
2. the directory `{uploads}` was lost: restore it from the same archive, with its owners and modes;
3. answer the questions below: one of the daily archives of `{daily}` holds `{invoice}`; a checksum of
   `{checked}/SHA256SUMS` does not match any more.

Answer below.
""").format(shop_conf=SHOP_CONF, site=SITE_ARCHIVE, extra=EXTRA_CONF, uploads=UPLOADS, daily=DAILY,
            invoice=d.invoice, checked=CHECKED)
            + hint(tr("""
**Hint 1.** Extracting a few members only, and where they are written, are in the table of section
@@ref:tar@@ and in the last paragraph under it; the command that checks a list of checksums is in
section @@ref:checksums@@.
"""))
            + hint(tr("""
**Hint 2.**

- List the archive first: the names to extract are those of the list, **without** the leading `/`
  (otherwise `Not found in archive`).
- Extract one file and one directory, nothing else: the archive also holds an old version of `{extra}`,
  which would replace yours. Choose the directory where tar writes, so that the files land in place.
- To search the daily archives, list them one after the other in a loop: there is nothing to extract.
- The names of `SHA256SUMS` are relative: run the check from `{checked}`, otherwise every file is
  missing (`No such file or directory`).
""").format(extra=EXTRA_CONF, checked=CHECKED), level=2)
            + hint(tr("""
**Hint 3.** On `recover`, in a root shell (`sudo -i`), the restoration:

```
tar -xpzf {site} -C / etc/shop/shop.conf var/www/shop/uploads
```

and the searches, in the order of the questions:

```
for f in {daily}/*.tar.gz; do tar -tzf $f | grep -q {invoice} && echo $f; done
cd {checked} && sha256sum -c SHA256SUMS
tar -tvzf {site} etc/shop/shop.conf
```
""").format(site=SITE_ARCHIVE, daily=DAILY, invoice=d.invoice, checked=CHECKED), level=3)
            + instructor(tr("""
**Solution.** In a root shell (`sudo -i`):

```
tar -tvzf {site}                                     # the names: etc/shop/shop.conf ...
tar -xpzf {site} -C / etc/shop/shop.conf var/www/shop/uploads
for f in {daily}/*.tar.gz; do tar -tzf $f | grep -q {invoice} && echo $f; done
cd {checked} && sha256sum -c SHA256SUMS
```
""").format(site=SITE_ARCHIVE, daily=DAILY, invoice=d.invoice, checked=CHECKED))
            + tr("""
- the daily archive that holds `{invoice}` (its file name): @@{{invoice:.+}}@@
- the file whose checksum fails (its name): @@{{corrupted:.+}}@@
- the date of `etc/shop/shop.conf` in `{site}` (YYYY-MM-DD): @@{{date:[0-9-]+}}@@
""").format(invoice=d.invoice, site=SITE_ARCHIVE)
            + hint(tr("""
**Hint 1.** The daily archive is the one whose list (`tar -t`) holds the invoice. `sha256sum -c` writes
one line per file: the name is before the colon, the verdict after it (section @@ref:checksums@@). The
date is a column of the detailed list of the archive (`tar -tv`, section @@ref:tar@@): the file in place
may have another one.
"""))
            + instructor(tr("""
**Answers.** `{invoice}`; `{corrupted}`; {date}.
""").format(**q2_answers)),
            cheat_answers={"final": q2_answers, "solve_part2": q2_answers},
        )
        tree = site_archive_tree(d)
        shop = recovered.get(SHOP_CONF)
        extra = recovered.get(EXTRA_CONF)
        self._element("conf_restored", 2, part2, shop is not None and shop.sha256 == _sha(tree["etc/shop/shop.conf"][0])
                      and extra is not None and extra.sha256 == _sha(current_extra(d)),
                      tr("the configuration restored, the other file untouched"))
        uploads = [p for p in tree if p.startswith("var/www/shop/uploads/")]
        uploads_ok = all(recovered.get(f"/{p}") is not None and recovered[f"/{p}"].sha256 == _sha(tree[p][0])
                         and recovered[f"/{p}"].owner == tree[p][2] and recovered[f"/{p}"].mode == tree[p][1]
                         for p in uploads)
        self._element("uploads_restored", 3, part2, uploads_ok, tr("the uploads restored with owners and modes"))
        typed_archive = norm(q2.get("invoice")).rsplit("/", 1)[-1]
        self._element("answer_invoice", 1, part2, same(typed_archive, d.invoice_archive)
                      or same(typed_archive, d.invoice_archive.removesuffix(".tar.gz")),
                      tr("an archive searched"))
        typed_corrupted = norm(q2.get("corrupted")).rsplit("/", 1)[-1].removesuffix(": FAILED")
        self._element("answer_corrupted", 2, part2, same(typed_corrupted, d.corrupted), tr("a failed checksum"))
        self._element("answer_date", 1, part2, same(q2.get("date"), d.member_day), tr("the date of a member"))

        # =====================================================================
        # Part 3: rsync
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 - Synchronising with rsync"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A mirror with rsync"),
            hash="44ffde4babf2aa1d",
            description=tr("""
Section @@ref:rsync@@. On `sync`, `{mirror}` is an old copy of `{source}`. Make it an exact mirror of
it, in one `rsync` command: the same files and contents, the same modes and dates, nothing more (a
file deleted from the source disappears from the mirror), except the temporary files (`*.{ext}`) and
the directory `{cache}/`, which must not be copied.
""").format(mirror=MIRROR, source=SOURCE, ext=d.scratch_ext, cache=d.cache_dir)
            + hint(tr("""
**Hint 1.** The example of section @@ref:rsync@@ has the same options; the items under it explain the
`/` at the end of the source, `--delete` and the patterns of `--exclude`.
"""))
            + hint(tr("""
**Hint 2.**

- Try the command with `-n --itemize-changes` first: it lists what would be copied, and `*deleting` in
  front of what would be removed.
- A directory `{mirror}/data` means that the source had no `/` at its end.
- Quote the pattern (`'*.{ext}'`): without quotes, the shell replaces it by the names of the current
  directory that match.
- `--delete` spares what is excluded. If a first try copied the temporary files or the excluded
  directory, they stay in the mirror: remove them by hand, or add `--delete-excluded` once.
""").format(mirror=MIRROR, ext=d.scratch_ext), level=2)
            + hint(tr("""
**Hint 3.** On `sync`, in a root shell (`sudo -i`):

```
rsync -a --delete --exclude '*.{ext}' --exclude '{cache}/' {source}/ {mirror}/
```
""").format(source=SOURCE, mirror=MIRROR, ext=d.scratch_ext, cache=d.cache_dir), level=3)
            + instructor(tr("""
**Solution.** In a root shell (`sudo -i`):
`rsync -a --delete --exclude '*.{ext}' --exclude '{cache}/' {source}/ {mirror}/` (test it first with
`-n --itemize-changes`).
""").format(source=SOURCE, mirror=MIRROR, ext=d.scratch_ext, cache=d.cache_dir)),
        )
        mirror = parse_snapshot(sync.get("mirror", ("", 1))[0])
        source = parse_snapshot(sync.get("source", ("", 1))[0])
        wanted = sync_wanted(d)
        mirror_files = {p: i for p, i in mirror.items() if i.is_file}
        same_content = bool(wanted) and all(p in mirror_files and mirror_files[p].sha256 == _sha(c)
                                            for p, c in wanted.items())
        self._element("mirror_content", 2, part3, same_content, tr("every file of the source, up to date"))
        self._element("mirror_deleted", 1, part3, same_content and d.obsolete not in mirror,
                      tr("the file deleted from the source is gone"))
        self._element("mirror_excludes", 1, part3, same_content and not any(left_out(d, p) for p in mirror),
                      tr("no temporary file, no cache"))
        meta = same_content and all(source.get(p) is not None and mirror_files[p].mode == source[p].mode
                                    and abs(mirror_files[p].mtime - source[p].mtime) < 1 for p in wanted)
        self._element("mirror_metadata", 1, part3, meta, tr("modes and dates kept"))

        # =====================================================================
        # Part 4: remote backup
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 - A remote backup"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A backup to the vault"),
            hash="d6aeda790e234584",
            description=tr("""
Section @@ref:remote@@. On `web`:

1. root must be able to log in to the account `{store}` of `vault` with an **ssh key**, without
   password (the password of `{store}` is `{password}`: you need it once);
2. write the script `{script}` that copies the site `{site}` into `{vault_dir}` on `vault`: every file
   of the site, hidden files included, at the same place under `{vault_dir}` (`{site}/<file>` becomes
   `{vault_dir}/<file>`; each evaluation adds the hidden file `{probe}` to the site and looks for it
   there). It must work with no human in front of it.
""").format(store=d.store_account, password=d.store_password, script=BACKUP_SCRIPT, site=SITE,
            vault_dir=VAULT_DIR, probe=PROBE)
            + hint(tr("""
**Hint 1.** Section @@ref:remote@@ creates the key, installs it on the other machine and tests it, in
three commands; copying a tree to another machine is in the examples of section @@ref:rsync@@.
"""))
            + hint(tr("""
**Hint 2.**

- A key with a passphrase would wait for somebody at night: leave it empty.
- `ssh -o BatchMode=yes {store}@vault true` never asks anything: `Permission denied` means that the key
  is not installed on `vault`.
- The evaluation starts `{script}` by its path: it needs its first line `#!/bin/sh` and the execution
  right. Run it yourself in the same way.
- Then `ssh {store}@vault ls -A {vault_dir}` must show the files of the site themselves, not a directory
  `site`: look at the `/` at the end of the source. A `*` in the source would forget the hidden files.
""").format(store=d.store_account, script=BACKUP_SCRIPT, vault_dir=VAULT_DIR), level=2)
            + hint(tr("""
**Hint 3.** On `web`, in a root shell (`sudo -i`); accept the key of `vault`, then type the password of
`{store}`:

```
ssh-keygen -t ed25519 -N '' -f /root/.ssh/id_ed25519
ssh-copy-id {store}@vault
```

the file `{script}`:

```
{content}```

then:

```
chmod 755 {script}
{script}
```
""").format(store=d.store_account, script=BACKUP_SCRIPT, content=backup_script(d)), level=3)
            + instructor(tr("""
**Solution.** In a root shell (`sudo -i`):

```
ssh-keygen -t ed25519 -N '' -f /root/.ssh/id_ed25519
ssh-copy-id {store}@vault                 # the password, once
ssh {store}@vault true                    # no password any more
```

`{script}` (then `chmod 755 {script}`):

```
{content}```

The `/` at the end of `{site}/` copies the content of the site, hidden files included, straight into
`{vault_dir}`: without it the files would land in `{vault_dir}/site/`, and `scp -r {site}/*` would leave
the hidden files out (the probe among them).
""").format(store=d.store_account, script=BACKUP_SCRIPT, content=backup_script(d), site=SITE,
            vault_dir=VAULT_DIR)),
        )
        login_rc = web.get("login", ("", 1))[1]
        lines = probe.splitlines()
        written = lines[0].strip() if lines and lines[0].strip().isdigit() else ""
        arrived = vault.get("probe", ("", 1))[0].strip()
        # a key restricted to a forced command (rrsync...) refuses `ssh store@vault true`: the probe that
        # the script sent with no one to type a password proves the key login as well
        self._element("key_login", 2, part4, login_rc == 0 or (written != "" and arrived == written),
                      tr("a key login to the vault"))
        self._element("script_sends", 3, part4, written != "" and arrived == written,
                      tr("the backup script sends a new file to the vault"))
        copied = parse_snapshot(vault.get("tree", ("", 1))[0])
        site = site_files(d)
        self._element("site_copied", 2, part4, written != "" and all(copied.get(p) is not None
                                                                     and copied[p].sha256 == _sha(c)
                                                                     for p, c in site.items()),
                      tr("the whole site on the vault"))

        # =====================================================================
        # Part 5: snapshots
        # =====================================================================
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 - Snapshots"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A snapshot with hard links"),
            hash="1901e47451b4f11c",
            description=tr("""
Section @@ref:snapshots@@. On `snap`, `{snaps}/{old}` is yesterday's snapshot of `{docs}`. Create today's
snapshot `{snaps}/{new}`: a complete copy of `{docs}` in which every file unchanged since yesterday is
a hard link to the file of `{old}` (it takes no space). Check with `ls -li` and `du -sh {snaps}/*`.
""").format(snaps=SNAP_ROOT, old=d.snap_old, docs=DOCS, new=d.snap_new)
            + hint(tr("""
**Hint 1.** Section @@ref:snapshots@@ gives the command with an example of two days, and says when a
file is linked.
"""))
            + hint(tr("""
**Hint 2.**

- `--link-dest` names yesterday's snapshot, with its absolute path. When the path is wrong, rsync only
  says `--link-dest arg does not exist` and copies everything.
- The first number of each line of `ls -li` is the inode: for an unchanged file it must be the same in
  both snapshots, for a changed file it must not.
- `{snaps}/{old}` is only read: do not copy anything into it.
- A snapshot made without the links can be repaired: the right command, run again, replaces the
  identical copies by links.
""").format(snaps=SNAP_ROOT, old=d.snap_old), level=2)
            + hint(tr("""
**Hint 3.** On `snap`, in a root shell (`sudo -i`):

```
rsync -a --link-dest={snaps}/{old} {docs}/ {snaps}/{new}/
```
""").format(snaps=SNAP_ROOT, old=d.snap_old, docs=DOCS, new=d.snap_new), level=3)
            + instructor(tr("""
**Solution.** In a root shell (`sudo -i`): `rsync -a --link-dest={snaps}/{old} {docs}/ {snaps}/{new}/`.
""").format(snaps=SNAP_ROOT, old=d.snap_old, docs=DOCS, new=d.snap_new)),
        )
        new = parse_snapshot(snap.get("new", ("", 1))[0])
        old = parse_snapshot(snap.get("old", ("", 1))[0])
        wanted_docs = snap_expected(d)
        complete_snap = bool(wanted_docs) and all(new.get(p) is not None and new[p].sha256 == _sha(c)
                                                  for p, c in wanted_docs.items())
        self._element("snapshot_complete", 2, part5, complete_snap, tr("today's snapshot is complete"))
        unchanged = [p for p in wanted_docs if p not in (d.changed_doc, d.new_doc)]
        linked = complete_snap and all(old.get(p) is not None and new[p].inode == old[p].inode for p in unchanged)
        self._element("snapshot_linked", 2, part5, linked, tr("unchanged files are hard links"))
        self._element("snapshot_changed", 1, part5, complete_snap and old.get(d.changed_doc) is not None
                      and new[d.changed_doc].inode != old[d.changed_doc].inode,
                      tr("the changed file is a new copy"))

        # =====================================================================
        # Bonus
        # =====================================================================
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: an encrypted archive, a nightly backup"),
            hash="fe1dc287ad25cd18",
            description=tr("""
Sections @@ref:checksums@@ and @@ref:remote@@.

1. On `archive`, create `{secret_archive}`: a gzip-compressed tar archive of `{secret}`, encrypted with
   `gpg` and the passphrase `{passphrase}`.
2. On `web`, run `{script}` every night at **{hour}:00**, from the crontab of root.
""").format(secret_archive=SECRET_ARCHIVE, secret=SECRET, passphrase=d.passphrase, script=BACKUP_SCRIPT,
            hour=d.cron_hour)
            + hint(tr("""
**Hint 1.** The end of section @@ref:checksums@@ has the pipe that archives and encrypts at once, and
the one that lists the content of the result; a crontab line for a backup of every night is in section
@@ref:remote@@.
"""))
            + hint(tr("""
**Hint 2.**

- Read your encrypted archive again with `gpg -d` and the passphrase of the task: a typing mistake is
  seen only then (`Bad session key`).
- `file` must say that the result is encrypted: a `.gpg` name proves nothing.
- In the crontab line, the minute comes first, then the hour, and `{script}` has its whole path.
  `crontab -l`, as root, must show the line; cron does not run on these machines, so do not wait for the backup.
""").format(script=BACKUP_SCRIPT), level=2)
            + hint(tr("""
**Hint 3.** On `archive`, in a root shell (`sudo -i`):

```
tar -czf - -C /srv secret | gpg --batch --yes --pinentry-mode loopback \\
    --passphrase '{passphrase}' -c -o {secret_archive}
```

On `web`, the line to add with `crontab -e`, in a root shell too (the crontab of root):

```
0 {hour} * * * {script}
```
""").format(passphrase=d.passphrase, secret_archive=SECRET_ARCHIVE, hour=d.cron_hour,
                  script=BACKUP_SCRIPT), level=3)
            + instructor(tr("""
**Solution.** In root shells:
`tar -czf - -C /srv secret | gpg --batch --yes --pinentry-mode loopback --passphrase '{passphrase}' -c -o {secret_archive}`;
`crontab -e`: `0 {hour} * * * {script}` (cron itself is not running in these machines: the line is
what is graded).
""").format(passphrase=d.passphrase, secret_archive=SECRET_ARCHIVE, hour=d.cron_hour, script=BACKUP_SCRIPT)),
        )
        listing = archive.get("secret", ("", 1))[0]
        self._element("encrypted", 2, bonus, all(f"secret/{p}" in listing or p in listing for p in secret_files(d)),
                      tr("an encrypted archive the passphrase opens"), bonus=True)
        crontab = parse_crontab(web.get("crontab", ("", 1))[0])
        self._element("nightly", 2, bonus, any(BACKUP_SCRIPT in e.command and e.values(0) == {0}
                                               and e.values(1) == {d.cron_hour} and e.values(2) == frozenset(range(1, 32))
                                               and e.values(3) == frozenset(range(1, 13))
                                               and e.values(4) == frozenset(range(7))
                                               for e in crontab), tr("the backup every night"), bonus=True)


_TRANSLATIONS = {'fr': {
    "Archives and backups: tar, compression and rsync": "Archives et sauvegardes : tar, compression et rsync",
    """**Contents**
""": """**Sommaire**
""",
    "What a backup must do": "Ce que doit faire une sauvegarde",
    """

A backup is worth what its **restoration** is worth. A few rules:

- **3-2-1**: three copies, on two kinds of media, one of them **elsewhere** (another machine, another
  building): a copy on the same disk dies with it, and a copy writable by the server dies with a
  ransomware;
- keep the **metadata**: owners, groups, modes, dates, links; a restored tree whose files all belong
  to root is broken;
- keep several **versions** (yesterday, last week, last month): a mistake is often noticed late;
- **check** the copies (checksums, test restorations), and **protect** them (encryption when they
  leave the machine, rights);
- automate everything (cron, timers) and watch that it runs.
""": """

Une sauvegarde vaut ce que vaut sa **restauration**. Quelques règles :

- **3-2-1** : trois copies, sur deux types de supports, dont une **ailleurs** (une autre machine, un autre
  bâtiment) : une copie sur le même disque meurt avec lui, et une copie modifiable par le serveur meurt avec
  un rançongiciel ;
- gardez les **métadonnées** : propriétaires, groupes, modes, dates, liens ; une arborescence restaurée dont
  tous les fichiers appartiennent à root est cassée ;
- gardez plusieurs **versions** (hier, la semaine dernière, le mois dernier) : une erreur est souvent
  remarquée tard ;
- **vérifiez** les copies (sommes de contrôle, restaurations de test), et **protégez**-les (chiffrement
  quand elles quittent la machine, droits) ;
- automatisez tout (cron, timers) et surveillez que cela tourne.
""",
    "tar": "tar",
    """

`tar` gathers a tree into one file (an **archive**), with its metadata:

| command | what it does |
|---------|--------------|
| `tar -czf out.tar.gz dir` | creates (`c`) a gzip-compressed (`z`) archive (`f` the file) of `dir` |
| `tar -cJf out.tar.xz dir`, `tar -cjf out.tar.bz2 dir`, `tar --zstd -cf out.tar.zst dir` | xz, bzip2, zstd |
| `tar -czf out.tar.gz -C /home projects` | changes to `/home` first: the members are named `projects/...` |
| `tar -tvf file` | lists (`t`) with details (`v`): mode, owner/group, size, date, name |
| `tar -xf file` | extracts into the current directory (`-C dir` elsewhere) |
| `tar -xf file path/in/archive` | extracts only these members (names as `tar -t` shows them) |
| `tar -xpf file` | keeps the modes (`p`, the default for root); root also restores the owners |

When it **creates** an archive, tar always records the owners, the groups and the modes: `-p` and
being root only matter when it **extracts**.

Member names are **relative**: given `/etc/nginx`, tar stores `etc/nginx/...` and says so
(``tar: Removing leading `/' from member names``). Extracting therefore writes **under the current
directory**: `cd /` (or `-C /`) to put files back in place, and extract only what you need. `tar` reads
the compression of an archive by itself when extracting or listing.
""": """

`tar` rassemble une arborescence dans un seul fichier (une **archive**), avec ses métadonnées :

| commande | ce qu'elle fait |
|---------|--------------|
| `tar -czf out.tar.gz rep` | crée (`c`) une archive compressée avec gzip (`z`) (`f` le fichier) de `rep` |
| `tar -cJf out.tar.xz rep`, `tar -cjf out.tar.bz2 rep`, `tar --zstd -cf out.tar.zst rep` | xz, bzip2, zstd |
| `tar -czf out.tar.gz -C /home projects` | se place d'abord dans `/home` : les membres sont nommés `projects/...` |
| `tar -tvf fichier` | liste (`t`) avec des détails (`v`) : mode, propriétaire/groupe, taille, date, nom |
| `tar -xf fichier` | extrait dans le répertoire courant (`-C rep` ailleurs) |
| `tar -xf fichier chemin/dans/archive` | n'extrait que ces membres (les noms tels que `tar -t` les montre) |
| `tar -xpf fichier` | garde les modes (`p`, le défaut pour root) ; root restaure aussi les propriétaires |

Quand il **crée** une archive, tar enregistre toujours les propriétaires, les groupes et les modes : `-p` et
le fait d'être root ne comptent que quand il **extrait**.

Les noms des membres sont **relatifs** : avec `/etc/nginx`, tar stocke `etc/nginx/...` et le dit
(``tar: Removing leading `/' from member names``). L'extraction écrit donc **sous le répertoire
courant** : `cd /` (ou `-C /`) pour remettre les fichiers à leur place, et n'extrayez que ce dont vous avez
besoin. `tar` reconnaît seul la compression d'une archive quand il l'extrait ou la liste.
""",
    "Compression": "La compression",
    """

| tool | speed | size | extension | keep the original |
|------|-------|------|-----------|-------------------|
| `gzip` | fast | good | `.gz` | `gzip -k file` |
| `bzip2` | slow | better | `.bz2` | `bzip2 -k file` |
| `xz` | slow | best | `.xz` | `xz -k file` |
| `zstd` | very fast | good to best | `.zst` | `zstd file` (always keeps it) |

Without `-k`, `gzip file` replaces `file` by `file.gz`; `gunzip file.gz` (or `gzip -d`) does the
reverse. `zcat`, `xzcat`, `zstdcat` print the content; `gzip -t`, `xz -t` test a file; `gzip -l` shows
the ratio. `file name` tells the format of a file whatever its name.
""": """

| outil | vitesse | taille | extension | garder l'original |
|------|-------|------|-----------|-------------------|
| `gzip` | rapide | bonne | `.gz` | `gzip -k fichier` |
| `bzip2` | lent | meilleure | `.bz2` | `bzip2 -k fichier` |
| `xz` | lent | la meilleure | `.xz` | `xz -k fichier` |
| `zstd` | très rapide | bonne à la meilleure | `.zst` | `zstd fichier` (le garde toujours) |

Sans `-k`, `gzip fichier` remplace `fichier` par `fichier.gz` ; `gunzip fichier.gz` (ou `gzip -d`) fait
l'inverse. `zcat`, `xzcat`, `zstdcat` affichent le contenu ; `gzip -t`, `xz -t` testent un fichier ;
`gzip -l` montre le taux. `file nom` donne le format d'un fichier quel que soit son nom.
""",
    "Checksums and encryption": "Sommes de contrôle et chiffrement",
    """

A **checksum** identifies a content: the same file always gives the same sum, a changed byte changes
it completely.

```
sha256sum *.csv > SHA256SUMS        # record
sha256sum -c SHA256SUMS             # check: OK or FAILED for each file
sha256sum -c --quiet SHA256SUMS     # only the failures
```

A copy that leaves the machine should be **encrypted**. With a passphrase (symmetric encryption):

```
tar -czf - -C /home projects | gpg --batch --yes --pinentry-mode loopback --passphrase 'the passphrase' -c -o projects.tar.gz.gpg
gpg --batch --pinentry-mode loopback --passphrase 'the passphrase' -d projects.tar.gz.gpg | tar -tzf -
```

`-` as a file name means the standard output or input: tar writes the archive into the pipe. `-c`
encrypts with a passphrase, `-o` names the output; `--yes` lets gpg replace an output file that
exists (without it a second run stops with `File exists`).
""": """

Une **somme de contrôle** identifie un contenu : le même fichier donne toujours la même somme, un octet
modifié la change complètement.

```
sha256sum *.csv > SHA256SUMS        # enregistrer
sha256sum -c SHA256SUMS             # vérifier : OK ou FAILED pour chaque fichier
sha256sum -c --quiet SHA256SUMS     # seulement les échecs
```

Une copie qui quitte la machine doit être **chiffrée**. Avec une phrase de passe (chiffrement symétrique) :

```
tar -czf - -C /home projects | gpg --batch --yes --pinentry-mode loopback --passphrase 'la phrase de passe' -c -o projects.tar.gz.gpg
gpg --batch --pinentry-mode loopback --passphrase 'la phrase de passe' -d projects.tar.gz.gpg | tar -tzf -
```

`-` comme nom de fichier désigne la sortie ou l'entrée standard : tar écrit l'archive dans le tube. `-c`
chiffre avec une phrase de passe, `-o` nomme la sortie ; `--yes` permet à gpg de remplacer un fichier de
sortie qui existe (sans lui, une deuxième exécution s'arrête sur `File exists`).
""",
    "rsync": "rsync",
    """

`rsync` copies a tree and, the next times, only what changed:

```
rsync -a [--delete] [--exclude PATTERN]... SRC/ DST/
```

For example:

```
rsync -a --delete --exclude '*.log' --exclude 'build/' /home/projects/ /mnt/usb/projects/
rsync -a --delete /home/projects/ backup@nas:/srv/backups/projects/   # to another machine, over ssh
rsync -an --delete --itemize-changes SRC/ DST/                          # -n: only show what would change
```

- `-a` (archive) keeps the tree, the symbolic links, the modes, the owners (as root), the dates; not
  the hard links (`-H`), the ACLs (`-A`) nor the extended attributes (`-X`); `-v` lists the files, `-z`
  compresses on the network, `--progress`;
- the **trailing slash** of the source matters: `src/` copies the **content** of `src`, `src` copies
  the directory itself (it becomes `dst/src/`);
- `--delete` removes from the destination what is no longer in the source: a mirror; without it the
  old files stay forever (and with it, a file deleted by mistake disappears from the copy at the next
  run: keep versions);
- an `--exclude` pattern without a leading `/` matches a name **at any depth** (`*.log` everywhere,
  `build/` every directory named `build`); a leading `/` anchors it at the top of the transfer
  (`/build/`), a trailing `/` makes it match directories only.
""": """

`rsync` copie une arborescence et, les fois suivantes, seulement ce qui a changé :

```
rsync -a [--delete] [--exclude MOTIF]... SRC/ DST/
```

Par exemple :

```
rsync -a --delete --exclude '*.log' --exclude 'build/' /home/projects/ /mnt/usb/projects/
rsync -a --delete /home/projects/ backup@nas:/srv/backups/projects/   # vers une autre machine, par ssh
rsync -an --delete --itemize-changes SRC/ DST/                          # -n : seulement montrer ce qui changerait
```

- `-a` (archive) garde l'arborescence, les liens symboliques, les modes, les propriétaires (en root), les
  dates ; pas les liens physiques (`-H`), les ACL (`-A`) ni les attributs étendus (`-X`) ; `-v` liste les
  fichiers, `-z` compresse sur le réseau, `--progress` ;
- la **barre oblique finale** de la source compte : `src/` copie le **contenu** de `src`, `src` copie le
  répertoire lui-même (il devient `dst/src/`) ;
- `--delete` supprime de la destination ce qui n'est plus dans la source : un miroir ; sans lui, les
  anciens fichiers restent pour toujours (et avec lui, un fichier supprimé par erreur disparaît de la copie
  à l'exécution suivante : gardez des versions) ;
- un motif de `--exclude` sans `/` au début désigne un nom **à toute profondeur** (`*.log` partout,
  `build/` chaque répertoire nommé `build`) ; un `/` au début l'ancre au sommet du transfert (`/build/`),
  un `/` final ne lui fait désigner que des répertoires.
""",
    "Remote backups with ssh": "Sauvegardes à distance par ssh",
    """

A backup that runs at night cannot type a password: the machine that sends uses an **ssh key**.

```
ssh-keygen -t ed25519 -N '' -f ~/.ssh/id_ed25519     # a key without passphrase, for an automatic job
ssh-copy-id USER@HOST                                # installs the public key (asks the password once)
ssh USER@HOST true                                   # no password asked any more
```

For example `ssh-copy-id backup@nas`, then `ssh backup@nas true`. Then a script in `/usr/local/sbin/`,
executable, with absolute paths, and a crontab line (`30 23 * * * /usr/local/sbin/backup-projects`).
Restrict what the key may do on the destination (`command=...` or `restrict` in `authorized_keys`), and
make the account of the destination unable to delete the old copies when you can (let the backup
server pull the data, or keep snapshots on the backup server itself).
""": """

Une sauvegarde qui tourne la nuit ne peut pas taper de mot de passe : la machine qui envoie utilise une
**clé ssh**.

```
ssh-keygen -t ed25519 -N '' -f ~/.ssh/id_ed25519     # une clé sans phrase de passe, pour une tâche automatique
ssh-copy-id USER@HOST                                # installe la clé publique (demande le mot de passe une fois)
ssh USER@HOST true                                   # plus aucun mot de passe demandé
```

Par exemple `ssh-copy-id backup@nas`, puis `ssh backup@nas true`. Ensuite un script dans
`/usr/local/sbin/`, exécutable, avec des chemins absolus, et une ligne de crontab
(`30 23 * * * /usr/local/sbin/backup-projects`). Restreignez ce que la clé peut faire sur la destination
(`command=...` ou `restrict` dans `authorized_keys`), et, quand vous le pouvez, faites en sorte que le
compte de la destination ne puisse pas supprimer les anciennes copies (laisser le serveur de sauvegarde
tirer les données, ou garder des instantanés sur le serveur de sauvegarde lui-même).
""",
    "Snapshots with hard links": "Instantanés avec des liens physiques",
    """

Keeping a full copy per day costs a lot. `rsync --link-dest` creates a new full tree in which every
file **unchanged** since the previous snapshot is a **hard link** to it: it takes no space, and each
snapshot still looks complete (deleting an old one never damages the others).

```
rsync -a --link-dest=PREVIOUS SRC/ NEW/
```

For example:

```
rsync -a --link-dest=/backup/projects/2026-11-30 /home/projects/ /backup/projects/2026-12-01/
ls -li /backup/projects/*/notes.txt     # the same inode number: one file, two names
du -sh /backup/projects/*               # the second snapshot takes only the changes
```

A file is linked only when its content, mode, owner and date are the same: copy with `-a`. The path of
`--link-dest` is absolute, or relative to the **destination**.
""": """

Garder une copie complète par jour coûte cher. `rsync --link-dest` crée une nouvelle arborescence complète
dans laquelle chaque fichier **inchangé** depuis l'instantané précédent est un **lien physique** vers
celui-ci : il ne prend pas de place, et chaque instantané a toujours l'air complet (supprimer un ancien
n'abîme jamais les autres).

```
rsync -a --link-dest=PRÉCÉDENT SRC/ NOUVEAU/
```

Par exemple :

```
rsync -a --link-dest=/backup/projects/2026-11-30 /home/projects/ /backup/projects/2026-12-01/
ls -li /backup/projects/*/notes.txt     # le même numéro d'inode : un fichier, deux noms
du -sh /backup/projects/*               # le second instantané ne prend que les changements
```

Un fichier n'est lié que si son contenu, son mode, son propriétaire et sa date sont les mêmes : copiez avec
`-a`. Le chemin de `--link-dest` est absolu, ou relatif à la **destination**.
""",
    "More metadata, increments, pulling (going further)":
        "Plus de métadonnées, l'incrémental, tirer les données (pour aller plus loin)",
    """

- `rsync -aHAX` keeps, beyond `-a`, the hard links, the ACLs and the extended attributes;
  `tar --acls --xattrs` records the ACLs and extended attributes (give the options again when
  extracting).
- Restoring on **another system**, whose accounts have other numbers: `tar --numeric-owner` and
  `rsync --numeric-ids` keep the numbers of the owners instead of matching them by name.
- An **incremental** tar archive stores only what changed since the previous run:
  `tar --listed-incremental=/backup/projects.snar -czf /backup/projects-1.tar.gz -C /home projects`
  (the first run, with a new `.snar` file, archives everything). To restore, extract the archives in
  order with `--listed-incremental=/dev/null`: the files deleted in between disappear again.
- **Pull** rather than push: the backup server connects to the machines and fetches their data
  (`rsync -a root@srv:/home/projects/ /srv/backups/srv/projects/`); a compromised machine then holds no
  key that reaches its backups.
""": """

- `rsync -aHAX` garde, en plus de `-a`, les liens physiques, les ACL et les attributs étendus ;
  `tar --acls --xattrs` enregistre les ACL et les attributs étendus (redonnez les options à
  l'extraction).
- Pour restaurer sur **un autre système**, dont les comptes ont d'autres numéros : `tar --numeric-owner` et
  `rsync --numeric-ids` gardent les numéros des propriétaires au lieu de les faire correspondre par nom.
- Une archive tar **incrémentale** ne stocke que ce qui a changé depuis l'exécution précédente :
  `tar --listed-incremental=/backup/projects.snar -czf /backup/projects-1.tar.gz -C /home projects`
  (la première exécution, avec un nouveau fichier `.snar`, archive tout). Pour restaurer, extrayez les
  archives dans l'ordre avec `--listed-incremental=/dev/null` : les fichiers supprimés entre-temps
  disparaissent à nouveau.
- **Tirer** plutôt que pousser : le serveur de sauvegarde se connecte aux machines et va chercher leurs
  données (`rsync -a root@srv:/home/projects/ /srv/backups/srv/projects/`) ; une machine compromise ne
  détient alors aucune clé qui atteint ses sauvegardes.
""",
    "Quick reference": "Aide-mémoire",
    """

| goal | command |
|------|---------|
| archive a directory under its own name | `tar -czf OUT.tar.gz -C PARENT NAME` |
| list an archive with details | `tar -tvf FILE` |
| extract some members in place | `tar -xpf FILE -C / path/in/archive` |
| compress keeping the original | `gzip -k FILE` |
| check checksums | `sha256sum -c SUMS` |
| mirror a tree | `rsync -a --delete SRC/ DST/` |
| exclude | `--exclude PATTERN` (at any depth; `/PATTERN` at the top only) |
| to another machine | `rsync -a SRC/ user@host:DST/`, key with `ssh-keygen` + `ssh-copy-id` |
| a snapshot | `rsync -a --link-dest=PREVIOUS SRC/ NEW/` |
| encrypt | `gpg -c`, decrypt `gpg -d` |
""": """

| but | commande |
|------|---------|
| archiver un répertoire sous son propre nom | `tar -czf OUT.tar.gz -C PARENT NOM` |
| lister une archive avec des détails | `tar -tvf FICHIER` |
| extraire quelques membres à leur place | `tar -xpf FICHIER -C / chemin/dans/archive` |
| compresser en gardant l'original | `gzip -k FICHIER` |
| vérifier des sommes de contrôle | `sha256sum -c SOMMES` |
| faire le miroir d'une arborescence | `rsync -a --delete SRC/ DST/` |
| exclure | `--exclude MOTIF` (à toute profondeur ; `/MOTIF` au sommet seulement) |
| vers une autre machine | `rsync -a SRC/ user@hôte:DST/`, une clé avec `ssh-keygen` + `ssh-copy-id` |
| un instantané | `rsync -a --link-dest=PRÉCÉDENT SRC/ NOUVEAU/` |
| chiffrer | `gpg -c`, déchiffrer `gpg -d` |
""",
    "Part 1: solution (three archives).": "Partie 1 : solution (trois archives).",
    "Part 2: solution (selective restoration; form filled).": "Partie 2 : solution (restauration sélective ; formulaire rempli).",
    "Part 3: solution (the mirror synchronised).": "Partie 3 : solution (le miroir synchronisé).",
    "Part 4: solution (key login, the backup script).": "Partie 4 : solution (connexion par clé, le script de sauvegarde).",
    "Part 5: solution (a snapshot with hard links).": "Partie 5 : solution (un instantané avec des liens physiques).",
    "Bonus: solution (an encrypted archive, the backup in cron).": "Bonus : solution (une archive chiffrée, la sauvegarde dans cron).",
    "Reference solution: every part and the bonus, forms filled.": "Solution de référence : toutes les parties et le bonus, formulaires remplis.",
    "Organisation of the lab": "Organisation du TP",
    """
Read the **Informations** tab first: it is the course of this lab (tar, compression, checksums,
rsync, ssh keys, snapshots). Open a terminal on the machines.

**Logging in.** A terminal asks for a login: type `admin`, then the password `admin` (nothing is shown while
you type it). You work as the ordinary user `admin`, and `sudo` gives you the rights of root when a command
needs them (the usual sign: `Permission denied`). It asks for the password of `admin`:

- `sudo command` runs one command as root;
- `sudo -i` opens a **root shell**: the prompt ends with `#` instead of `$`, and `exit` closes it.

In `sudo command > file`, your own shell opens the file, without the rights of root: use a root shell for
that. A backup reads the files of everybody and puts back their owners, which only root may do: do the work
of this lab in a root shell. Nobody can log in as root here: its password is locked.

| machine | address | parts | what is there |
|---------|---------|-------|---------------|
| `archive` | {archive} | 1, bonus | a web site in `{www}`, a configuration in `{app}`, a big log |
| `recover` | {recover} | 2 | archives in `/backup`, a damaged configuration |
| `sync` | {sync} | 3 | data in `{source}`, an old mirror in `{mirror}` |
| `web` | {web} | 4, bonus | a site in `{site}` to back up to `vault` |
| `vault` | {vault} | 4 | the backup server: the account `{store}`, password `{password}` |
| `snap` | {snap} | 5 | documents in `{docs}`, last snapshot in `{snaps}/{old}` |

The parts can be done in any order. To check part 4, each evaluation adds a file `{probe}` to
`{site}` on `web`, runs your backup script, and looks for the file on `vault` (then removes it from
`web`). Use the evaluation button to see your progress.
""": """
Lisez d'abord l'onglet **Informations** : c'est le cours de ce TP (tar, compression, sommes de contrôle,
rsync, clés ssh, instantanés). Ouvrez un terminal sur les machines.

**Se connecter.** Un terminal demande un nom d'utilisateur (`login:`) : tapez `admin`, puis le mot de passe
`admin` (rien ne s'affiche pendant la saisie). Vous travaillez sous le compte ordinaire `admin`, et `sudo`
vous donne les droits de root quand une commande en a besoin (le signe habituel : `Permission denied`). Il
demande le mot de passe d'`admin` :

- `sudo commande` lance une commande en root ;
- `sudo -i` ouvre un **shell root** : l'invite se termine par `#` au lieu de `$`, et `exit` le ferme.

Dans `sudo commande > fichier`, c'est votre propre shell qui ouvre le fichier, sans les droits de root :
utilisez un shell root pour cela. Une sauvegarde lit les fichiers de tout le monde et remet leurs
propriétaires, ce que seul root peut faire : faites le travail de ce TP dans un shell root. Personne ne peut
se connecter en root ici : son mot de passe est verrouillé.

| machine | adresse | parties | ce qu'il y a |
|---------|---------|-------|---------------|
| `archive` | {archive} | 1, bonus | un site web dans `{www}`, une configuration dans `{app}`, un gros journal |
| `recover` | {recover} | 2 | des archives dans `/backup`, une configuration abîmée |
| `sync` | {sync} | 3 | des données dans `{source}`, un ancien miroir dans `{mirror}` |
| `web` | {web} | 4, bonus | un site dans `{site}` à sauvegarder vers `vault` |
| `vault` | {vault} | 4 | le serveur de sauvegarde : le compte `{store}`, mot de passe `{password}` |
| `snap` | {snap} | 5 | des documents dans `{docs}`, le dernier instantané dans `{snaps}/{old}` |

Les parties peuvent être faites dans n'importe quel ordre. Pour vérifier la partie 4, chaque évaluation
ajoute un fichier `{probe}` à `{site}` sur `web`, lance votre script de sauvegarde, et cherche le fichier sur
`vault` (puis le supprime de `web`). Utilisez le bouton d'évaluation pour voir votre progression.
""",
    """
**For the instructor.** Each question ends with its solution, computed for the values of this
project. The state `final` applies every part and the bonus and fills the form; `solve_part1` to
`solve_part5` and `solve_bonus` do it one part at a time (the key of part 4 is installed with
`ssh-copy-id` and an askpass script holding the password of `{store}`). The grading reads, on `archive`,
the listings `tar -tv` of the two archives (after `gzip -t` / `xz -t`), the checksums of the log and of
its `.gz`, and the encrypted archive opened with the passphrase; on `recover`, the checksums, owners and
modes of the restored files; on `sync`, both trees (contents, modes, dates); on `web`, the probe file it
adds to `{site}` before running `{script}`, `ssh {store}@vault true` and the crontab of root; on
`vault`, that probe and the tree of `{vault_dir}`; on `snap`, both snapshots (contents and inode numbers).
""": """
**Pour l'enseignant.** Chaque question se termine par sa solution, calculée pour les valeurs de ce projet.
L'état `final` applique toutes les parties et le bonus et remplit le formulaire ; `solve_part1` à
`solve_part5` et `solve_bonus` le font une partie à la fois (la clé de la partie 4 est installée avec
`ssh-copy-id` et un script askpass qui contient le mot de passe de `{store}`). L'évaluation lit, sur
`archive`, les listes `tar -tv` des deux archives (après `gzip -t` / `xz -t`), les empreintes du journal et
de son `.gz`, et l'archive chiffrée ouverte avec la phrase de passe ; sur `recover`, les empreintes, les
propriétaires et les modes des fichiers restaurés ; sur `sync`, les deux arborescences (contenus, modes,
dates) ; sur `web`, le fichier sonde qu'elle ajoute à `{site}` avant de lancer `{script}`,
`ssh {store}@vault true` et la crontab de root ; sur `vault`, cette sonde et l'arborescence de
`{vault_dir}` ; sur `snap`, les deux instantanés (contenus et numéros d'inode).
""",
    "Part 1 - Archives and compression": "Partie 1 - Archives et compression",
    "Creating archives": "Créer des archives",
    """
Sections @@ref:tar@@ and @@ref:compression@@. On `archive`:

1. create `{www_archive}`, a gzip-compressed tar archive of the site `{www}` whose members are named
   `www/...` (not `/srv/www/...` nor `srv/www/...`), keeping the owners and the modes of the files;
2. create `{app_archive}`, an xz-compressed archive of `{app}` (its members named `etc/app/...`);
3. compress the log `{log}` with gzip, **keeping** the original file.

Check each archive with `tar -tvf`.
""": """
Sections @@ref:tar@@ et @@ref:compression@@. Sur `archive` :

1. créez `{www_archive}`, une archive tar compressée avec gzip du site `{www}` dont les membres sont nommés
   `www/...` (ni `/srv/www/...` ni `srv/www/...`), en gardant les propriétaires et les modes des fichiers ;
2. créez `{app_archive}`, une archive de `{app}` compressée avec xz (ses membres nommés `etc/app/...`) ;
3. compressez le journal `{log}` avec gzip, en **gardant** le fichier d'origine.

Vérifiez chaque archive avec `tar -tvf`.
""",
    """
**Hint 1.** The first table of section @@ref:tar@@ has the letter of each compression and the use of
`-C`; how to compress without losing the original is in the last column of the table of section
@@ref:compression@@.
""": """
**Indice 1.** Le premier tableau de la section @@ref:tar@@ a la lettre de chaque compression et l'usage
de `-C` ; la façon de compresser sans perdre l'original est dans la dernière colonne du tableau de la
section @@ref:compression@@.
""",
    """
**Hint 2.**

- The members get the names you give on the command line: go to the right directory with `-C`, then name
  what you archive from there. In the list of `tar -tvf`, every name must start with `www/`, or with
  `etc/app/`.
- tar compresses according to its **letter**, not to the name of the file: without it, `gzip -t` answers
  `not in gzip format`.
- `gzip` alone removes the original. If `{log}` is gone, `gunzip` on the `.gz` file brings it back.
""": """
**Indice 2.**

- Les membres prennent les noms que vous donnez sur la ligne de commande : allez dans le bon répertoire
  avec `-C`, puis nommez ce que vous archivez à partir de là. Dans la liste de `tar -tvf`, chaque nom
  doit commencer par `www/`, ou par `etc/app/`.
- tar compresse selon sa **lettre**, pas selon le nom du fichier : sans elle, `gzip -t` répond
  `not in gzip format`.
- `gzip` seul supprime l'original. Si `{log}` a disparu, `gunzip` sur le fichier `.gz` le fait revenir.
""",
    """
**Hint 3.** On `archive`, in a root shell (`sudo -i`):

```
tar -czf {www_archive} -C /srv www
tar -cJf {app_archive} -C / etc/app
gzip -k {log}
```
""": """
**Indice 3.** Sur `archive`, dans un shell root (`sudo -i`) :

```
tar -czf {www_archive} -C /srv www
tar -cJf {app_archive} -C / etc/app
gzip -k {log}
```
""",
    """
**Solution.** In a root shell (`sudo -i`):

```
tar -czf {www_archive} -C /srv www
tar -cJf {app_archive} -C / etc/app
gzip -k {log}
```

tar always records the owners and the modes when it creates an archive (`-p` and root matter when
extracting).
""": """
**Solution.** Sur `archive`, dans un shell root (`sudo -i`) :

```
tar -czf {www_archive} -C /srv www
tar -cJf {app_archive} -C / etc/app
gzip -k {log}
```

tar enregistre toujours les propriétaires et les modes quand il crée une archive (`-p` et root comptent à
l'extraction).
""",
    "the site archived with relative paths": "le site archivé avec des chemins relatifs",
    "owners and modes kept": "propriétaires et modes gardés",
    "the configuration in an xz archive": "la configuration dans une archive xz",
    "the log compressed, the original kept": "le journal compressé, l'original gardé",
    "Part 2 - Restoring and checking": "Partie 2 - Restaurer et vérifier",
    "Restoring and checking": "Restaurer et vérifier",
    """
Sections @@ref:tar@@ and @@ref:checksums@@. On `recover`:

1. `{shop_conf}` is damaged: put back the version of the archive `{site}`, in place, **without**
   touching the other files of `/etc/shop` (`{extra}` was changed since the backup and must stay as it
   is now);
2. the directory `{uploads}` was lost: restore it from the same archive, with its owners and modes;
3. answer the questions below: one of the daily archives of `{daily}` holds `{invoice}`; a checksum of
   `{checked}/SHA256SUMS` does not match any more.

Answer below.
""": """
Sections @@ref:tar@@ et @@ref:checksums@@. Sur `recover` :

1. `{shop_conf}` est abîmé : remettez la version de l'archive `{site}`, à sa place, **sans** toucher aux
   autres fichiers de `/etc/shop` (`{extra}` a été modifié depuis la sauvegarde et doit rester tel qu'il est
   maintenant) ;
2. le répertoire `{uploads}` a été perdu : restaurez-le à partir de la même archive, avec ses propriétaires
   et ses modes ;
3. répondez aux questions ci-dessous : l'une des archives quotidiennes de `{daily}` contient `{invoice}` ;
   une somme de contrôle de `{checked}/SHA256SUMS` ne correspond plus.

Répondez ci-dessous.
""",
    """
**Hint 1.** Extracting a few members only, and where they are written, are in the table of section
@@ref:tar@@ and in the last paragraph under it; the command that checks a list of checksums is in
section @@ref:checksums@@.
""": """
**Indice 1.** L'extraction de quelques membres seulement, et l'endroit où ils sont écrits, sont dans le
tableau de la section @@ref:tar@@ et dans le dernier paragraphe sous ce tableau ; la commande qui
vérifie une liste de sommes de contrôle est dans la section @@ref:checksums@@.
""",
    """
**Hint 2.**

- List the archive first: the names to extract are those of the list, **without** the leading `/`
  (otherwise `Not found in archive`).
- Extract one file and one directory, nothing else: the archive also holds an old version of `{extra}`,
  which would replace yours. Choose the directory where tar writes, so that the files land in place.
- To search the daily archives, list them one after the other in a loop: there is nothing to extract.
- The names of `SHA256SUMS` are relative: run the check from `{checked}`, otherwise every file is
  missing (`No such file or directory`).
""": """
**Indice 2.**

- Listez d'abord l'archive : les noms à extraire sont ceux de la liste, **sans** le `/` du début (sinon
  `Not found in archive`).
- N'extrayez qu'un fichier et un répertoire : l'archive contient aussi une ancienne version de
  `{extra}`, qui remplacerait la vôtre. Choisissez le répertoire où tar écrit, pour que les fichiers
  arrivent en place.
- Pour chercher dans les archives quotidiennes, listez-les l'une après l'autre dans une boucle : il n'y
  a rien à extraire.
- Les noms de `SHA256SUMS` sont relatifs : lancez la vérification depuis `{checked}`, sinon tous les
  fichiers manquent (`No such file or directory`).
""",
    """
**Hint 3.** On `recover`, in a root shell (`sudo -i`), the restoration:

```
tar -xpzf {site} -C / etc/shop/shop.conf var/www/shop/uploads
```

and the searches, in the order of the questions:

```
for f in {daily}/*.tar.gz; do tar -tzf $f | grep -q {invoice} && echo $f; done
cd {checked} && sha256sum -c SHA256SUMS
tar -tvzf {site} etc/shop/shop.conf
```
""": """
**Indice 3.** Sur `recover`, dans un shell root (`sudo -i`), la restauration :

```
tar -xpzf {site} -C / etc/shop/shop.conf var/www/shop/uploads
```

et les recherches, dans l'ordre des questions :

```
for f in {daily}/*.tar.gz; do tar -tzf $f | grep -q {invoice} && echo $f; done
cd {checked} && sha256sum -c SHA256SUMS
tar -tvzf {site} etc/shop/shop.conf
```
""",
    """
**Solution.** In a root shell (`sudo -i`):

```
tar -tvzf {site}                                     # the names: etc/shop/shop.conf ...
tar -xpzf {site} -C / etc/shop/shop.conf var/www/shop/uploads
for f in {daily}/*.tar.gz; do tar -tzf $f | grep -q {invoice} && echo $f; done
cd {checked} && sha256sum -c SHA256SUMS
```
""": """
**Solution.** Dans un shell root (`sudo -i`) :

```
tar -tvzf {site}                                     # les noms : etc/shop/shop.conf ...
tar -xpzf {site} -C / etc/shop/shop.conf var/www/shop/uploads
for f in {daily}/*.tar.gz; do tar -tzf $f | grep -q {invoice} && echo $f; done
cd {checked} && sha256sum -c SHA256SUMS
```
""",
    """
- the daily archive that holds `{invoice}` (its file name): @@{{invoice:.+}}@@
- the file whose checksum fails (its name): @@{{corrupted:.+}}@@
- the date of `etc/shop/shop.conf` in `{site}` (YYYY-MM-DD): @@{{date:[0-9-]+}}@@
""": """
- l'archive quotidienne qui contient `{invoice}` (son nom de fichier) : @@{{invoice:.+}}@@
- le fichier dont la somme de contrôle échoue (son nom) : @@{{corrupted:.+}}@@
- la date de `etc/shop/shop.conf` dans `{site}` (AAAA-MM-JJ) : @@{{date:[0-9-]+}}@@
""",
    """
**Hint 1.** The daily archive is the one whose list (`tar -t`) holds the invoice. `sha256sum -c` writes
one line per file: the name is before the colon, the verdict after it (section @@ref:checksums@@). The
date is a column of the detailed list of the archive (`tar -tv`, section @@ref:tar@@): the file in place
may have another one.
""": """
**Indice 1.** L'archive quotidienne est celle dont la liste (`tar -t`) contient la facture.
`sha256sum -c` écrit une ligne par fichier : le nom est avant les deux-points, le verdict après (section
@@ref:checksums@@). La date est une colonne de la liste détaillée de l'archive (`tar -tv`, section
@@ref:tar@@) : le fichier en place peut en avoir une autre.
""",
    """
**Answers.** `{invoice}`; `{corrupted}`; {date}.
""": """
**Réponses.** `{invoice}` ; `{corrupted}` ; {date}.
""",
    "the configuration restored, the other file untouched": "la configuration restaurée, l'autre fichier intact",
    "the uploads restored with owners and modes": "les uploads restaurés avec propriétaires et modes",
    "an archive searched": "une archive fouillée",
    "a failed checksum": "une somme de contrôle en échec",
    "the date of a member": "la date d'un membre",
    "Part 3 - Synchronising with rsync": "Partie 3 - Synchroniser avec rsync",
    "A mirror with rsync": "Un miroir avec rsync",
    """
Section @@ref:rsync@@. On `sync`, `{mirror}` is an old copy of `{source}`. Make it an exact mirror of
it, in one `rsync` command: the same files and contents, the same modes and dates, nothing more (a
file deleted from the source disappears from the mirror), except the temporary files (`*.{ext}`) and
the directory `{cache}/`, which must not be copied.
""": """
Section @@ref:rsync@@. Sur `sync`, `{mirror}` est une ancienne copie de `{source}`. Faites-en un miroir exact,
en une seule commande `rsync` : les mêmes fichiers et contenus, les mêmes modes et dates, rien de plus (un
fichier supprimé de la source disparaît du miroir), sauf les fichiers temporaires (`*.{ext}`) et le
répertoire `{cache}/`, qui ne doivent pas être copiés.
""",
    """
**Hint 1.** The example of section @@ref:rsync@@ has the same options; the items under it explain the
`/` at the end of the source, `--delete` and the patterns of `--exclude`.
""": """
**Indice 1.** L'exemple de la section @@ref:rsync@@ a les mêmes options ; les points qui le suivent
expliquent le `/` à la fin de la source, `--delete` et les motifs de `--exclude`.
""",
    """
**Hint 2.**

- Try the command with `-n --itemize-changes` first: it lists what would be copied, and `*deleting` in
  front of what would be removed.
- A directory `{mirror}/data` means that the source had no `/` at its end.
- Quote the pattern (`'*.{ext}'`): without quotes, the shell replaces it by the names of the current
  directory that match.
- `--delete` spares what is excluded. If a first try copied the temporary files or the excluded
  directory, they stay in the mirror: remove them by hand, or add `--delete-excluded` once.
""": """
**Indice 2.**

- Essayez d'abord la commande avec `-n --itemize-changes` : elle liste ce qui serait copié, et
  `*deleting` devant ce qui serait supprimé.
- Un répertoire `{mirror}/data` veut dire que la source n'avait pas de `/` à la fin.
- Mettez le motif entre apostrophes (`'*.{ext}'`) : sans elles, le shell le remplace par les noms du
  répertoire courant qui correspondent.
- `--delete` épargne ce qui est exclu. Si un premier essai a copié les fichiers temporaires ou le
  répertoire exclu, ils restent dans le miroir : supprimez-les à la main, ou ajoutez une fois
  `--delete-excluded`.
""",
    """
**Hint 3.** On `sync`, in a root shell (`sudo -i`):

```
rsync -a --delete --exclude '*.{ext}' --exclude '{cache}/' {source}/ {mirror}/
```
""": """
**Indice 3.** Sur `sync`, dans un shell root (`sudo -i`) :

```
rsync -a --delete --exclude '*.{ext}' --exclude '{cache}/' {source}/ {mirror}/
```
""",
    """
**Solution.** In a root shell (`sudo -i`):
`rsync -a --delete --exclude '*.{ext}' --exclude '{cache}/' {source}/ {mirror}/` (test it first with
`-n --itemize-changes`).
""": """
**Solution.** Dans un shell root (`sudo -i`) :
`rsync -a --delete --exclude '*.{ext}' --exclude '{cache}/' {source}/ {mirror}/` (testez-le d'abord avec
`-n --itemize-changes`).
""",
    "every file of the source, up to date": "chaque fichier de la source, à jour",
    "the file deleted from the source is gone": "le fichier supprimé de la source a disparu",
    "no temporary file, no cache": "aucun fichier temporaire, pas de cache",
    "modes and dates kept": "modes et dates gardés",
    "Part 4 - A remote backup": "Partie 4 - Une sauvegarde à distance",
    "A backup to the vault": "Une sauvegarde vers le coffre",
    """
Section @@ref:remote@@. On `web`:

1. root must be able to log in to the account `{store}` of `vault` with an **ssh key**, without
   password (the password of `{store}` is `{password}`: you need it once);
2. write the script `{script}` that copies the site `{site}` into `{vault_dir}` on `vault`: every file
   of the site, hidden files included, at the same place under `{vault_dir}` (`{site}/<file>` becomes
   `{vault_dir}/<file>`; each evaluation adds the hidden file `{probe}` to the site and looks for it
   there). It must work with no human in front of it.
""": """
Section @@ref:remote@@. Sur `web` :

1. root doit pouvoir se connecter au compte `{store}` de `vault` avec une **clé ssh**, sans mot de passe (le
   mot de passe de `{store}` est `{password}` : vous en aurez besoin une fois) ;
2. écrivez le script `{script}` qui copie le site `{site}` dans `{vault_dir}` sur `vault` : chaque
   fichier du site, fichiers cachés compris, à la même place sous `{vault_dir}` (`{site}/<fichier>` devient
   `{vault_dir}/<fichier>` ; chaque évaluation ajoute au site le fichier caché `{probe}` et l'y cherche).
   Il doit fonctionner sans personne devant.
""",
    """
**Hint 1.** Section @@ref:remote@@ creates the key, installs it on the other machine and tests it, in
three commands; copying a tree to another machine is in the examples of section @@ref:rsync@@.
""": """
**Indice 1.** La section @@ref:remote@@ crée la clé, l'installe sur l'autre machine et la teste, en
trois commandes ; la copie d'un arbre vers une autre machine est dans les exemples de la section
@@ref:rsync@@.
""",
    """
**Hint 2.**

- A key with a passphrase would wait for somebody at night: leave it empty.
- `ssh -o BatchMode=yes {store}@vault true` never asks anything: `Permission denied` means that the key
  is not installed on `vault`.
- The evaluation starts `{script}` by its path: it needs its first line `#!/bin/sh` and the execution
  right. Run it yourself in the same way.
- Then `ssh {store}@vault ls -A {vault_dir}` must show the files of the site themselves, not a directory
  `site`: look at the `/` at the end of the source. A `*` in the source would forget the hidden files.
""": """
**Indice 2.**

- Une clé avec une phrase de passe attendrait quelqu'un la nuit : laissez-la vide.
- `ssh -o BatchMode=yes {store}@vault true` ne demande jamais rien : `Permission denied` veut dire que
  la clé n'est pas installée sur `vault`.
- L'évaluation lance `{script}` par son chemin : il lui faut sa première ligne `#!/bin/sh` et le droit
  d'exécution. Lancez-le vous-même de la même façon.
- Ensuite, `ssh {store}@vault ls -A {vault_dir}` doit montrer les fichiers du site eux-mêmes, pas un
  répertoire `site` : regardez le `/` à la fin de la source. Un `*` dans la source oublierait les
  fichiers cachés.
""",
    """
**Hint 3.** On `web`, in a root shell (`sudo -i`); accept the key of `vault`, then type the password of
`{store}`:

```
ssh-keygen -t ed25519 -N '' -f /root/.ssh/id_ed25519
ssh-copy-id {store}@vault
```

the file `{script}`:

```
{content}```

then:

```
chmod 755 {script}
{script}
```
""": """
**Indice 3.** Sur `web`, dans un shell root (`sudo -i`) ; acceptez la clé de `vault`, puis tapez le mot de
passe de `{store}` :

```
ssh-keygen -t ed25519 -N '' -f /root/.ssh/id_ed25519
ssh-copy-id {store}@vault
```

le fichier `{script}` :

```
{content}```

puis :

```
chmod 755 {script}
{script}
```
""",
    """
**Solution.** In a root shell (`sudo -i`):

```
ssh-keygen -t ed25519 -N '' -f /root/.ssh/id_ed25519
ssh-copy-id {store}@vault                 # the password, once
ssh {store}@vault true                    # no password any more
```

`{script}` (then `chmod 755 {script}`):

```
{content}```

The `/` at the end of `{site}/` copies the content of the site, hidden files included, straight into
`{vault_dir}`: without it the files would land in `{vault_dir}/site/`, and `scp -r {site}/*` would leave
the hidden files out (the probe among them).
""": """
**Solution.** Dans un shell root (`sudo -i`) :

```
ssh-keygen -t ed25519 -N '' -f /root/.ssh/id_ed25519
ssh-copy-id {store}@vault                 # le mot de passe, une fois
ssh {store}@vault true                    # plus de mot de passe
```

`{script}` (puis `chmod 755 {script}`) :

```
{content}```

Le `/` à la fin de `{site}/` copie le contenu du site, fichiers cachés compris, directement dans
`{vault_dir}` : sans lui les fichiers arriveraient dans `{vault_dir}/site/`, et `scp -r {site}/*` laisserait
de côté les fichiers cachés (la sonde parmi eux).
""",
    "a key login to the vault": "une connexion par clé vers le coffre",
    "the backup script sends a new file to the vault": "le script de sauvegarde envoie un nouveau fichier vers le coffre",
    "the whole site on the vault": "le site entier sur le coffre",
    "Part 5 - Snapshots": "Partie 5 - Instantanés",
    "A snapshot with hard links": "Un instantané avec des liens physiques",
    """
Section @@ref:snapshots@@. On `snap`, `{snaps}/{old}` is yesterday's snapshot of `{docs}`. Create today's
snapshot `{snaps}/{new}`: a complete copy of `{docs}` in which every file unchanged since yesterday is
a hard link to the file of `{old}` (it takes no space). Check with `ls -li` and `du -sh {snaps}/*`.
""": """
Section @@ref:snapshots@@. Sur `snap`, `{snaps}/{old}` est l'instantané d'hier de `{docs}`. Créez
l'instantané du jour `{snaps}/{new}` : une copie complète de `{docs}` dans laquelle chaque fichier inchangé
depuis hier est un lien physique vers le fichier de `{old}` (il ne prend pas de place). Vérifiez avec
`ls -li` et `du -sh {snaps}/*`.
""",
    """
**Hint 1.** Section @@ref:snapshots@@ gives the command with an example of two days, and says when a
file is linked.
""": """
**Indice 1.** La section @@ref:snapshots@@ donne la commande avec un exemple de deux jours, et dit quand
un fichier est lié.
""",
    """
**Hint 2.**

- `--link-dest` names yesterday's snapshot, with its absolute path. When the path is wrong, rsync only
  says `--link-dest arg does not exist` and copies everything.
- The first number of each line of `ls -li` is the inode: for an unchanged file it must be the same in
  both snapshots, for a changed file it must not.
- `{snaps}/{old}` is only read: do not copy anything into it.
- A snapshot made without the links can be repaired: the right command, run again, replaces the
  identical copies by links.
""": """
**Indice 2.**

- `--link-dest` nomme l'instantané d'hier, avec son chemin absolu. Quand le chemin est faux, rsync dit
  seulement `--link-dest arg does not exist` et copie tout.
- Le premier nombre de chaque ligne de `ls -li` est l'inode : pour un fichier inchangé il doit être le
  même dans les deux instantanés, pour un fichier modifié il ne doit pas l'être.
- `{snaps}/{old}` est seulement lu : n'y copiez rien.
- Un instantané fait sans les liens se répare : la bonne commande, lancée à nouveau, remplace les copies
  identiques par des liens.
""",
    """
**Hint 3.** On `snap`, in a root shell (`sudo -i`):

```
rsync -a --link-dest={snaps}/{old} {docs}/ {snaps}/{new}/
```
""": """
**Indice 3.** Sur `snap`, dans un shell root (`sudo -i`) :

```
rsync -a --link-dest={snaps}/{old} {docs}/ {snaps}/{new}/
```
""",
    """
**Solution.** In a root shell (`sudo -i`): `rsync -a --link-dest={snaps}/{old} {docs}/ {snaps}/{new}/`.
""": """
**Solution.** Dans un shell root (`sudo -i`) : `rsync -a --link-dest={snaps}/{old} {docs}/ {snaps}/{new}/` (sur `snap`).
""",
    "today's snapshot is complete": "l'instantané du jour est complet",
    "unchanged files are hard links": "les fichiers inchangés sont des liens physiques",
    "the changed file is a new copy": "le fichier modifié est une nouvelle copie",
    "Bonus": "Bonus",
    "Bonus: an encrypted archive, a nightly backup": "Bonus : une archive chiffrée, une sauvegarde chaque nuit",
    """
Sections @@ref:checksums@@ and @@ref:remote@@.

1. On `archive`, create `{secret_archive}`: a gzip-compressed tar archive of `{secret}`, encrypted with
   `gpg` and the passphrase `{passphrase}`.
2. On `web`, run `{script}` every night at **{hour}:00**, from the crontab of root.
""": """
Sections @@ref:checksums@@ et @@ref:remote@@.

1. Sur `archive`, créez `{secret_archive}` : une archive tar de `{secret}` compressée avec gzip, chiffrée
   avec `gpg` et la phrase de passe `{passphrase}`.
2. Sur `web`, lancez `{script}` chaque nuit à **{hour}:00**, depuis la crontab de root.
""",
    """
**Hint 1.** The end of section @@ref:checksums@@ has the pipe that archives and encrypts at once, and
the one that lists the content of the result; a crontab line for a backup of every night is in section
@@ref:remote@@.
""": """
**Indice 1.** La fin de la section @@ref:checksums@@ a le tube qui archive et chiffre à la fois, et
celui qui liste le contenu du résultat ; une ligne de crontab pour une sauvegarde de chaque nuit est
dans la section @@ref:remote@@.
""",
    """
**Hint 2.**

- Read your encrypted archive again with `gpg -d` and the passphrase of the task: a typing mistake is
  seen only then (`Bad session key`).
- `file` must say that the result is encrypted: a `.gpg` name proves nothing.
- In the crontab line, the minute comes first, then the hour, and `{script}` has its whole path.
  `crontab -l`, as root, must show the line; cron does not run on these machines, so do not wait for the backup.
""": """
**Indice 2.**

- Relisez votre archive chiffrée avec `gpg -d` et la phrase de passe de l'énoncé : une faute de frappe
  ne se voit qu'à ce moment-là (`Bad session key`).
- `file` doit dire que le résultat est chiffré : un nom en `.gpg` ne prouve rien.
- Dans la ligne de crontab, la minute vient d'abord, puis l'heure, et `{script}` a son chemin complet.
  `crontab -l`, en root, doit montrer la ligne ; cron ne tourne pas sur ces machines, n'attendez donc pas la
  sauvegarde.
""",
    """
**Hint 3.** On `archive`, in a root shell (`sudo -i`):

```
tar -czf - -C /srv secret | gpg --batch --yes --pinentry-mode loopback \\
    --passphrase '{passphrase}' -c -o {secret_archive}
```

On `web`, the line to add with `crontab -e`, in a root shell too (the crontab of root):

```
0 {hour} * * * {script}
```
""": """
**Indice 3.** Sur `archive`, dans un shell root (`sudo -i`) :

```
tar -czf - -C /srv secret | gpg --batch --yes --pinentry-mode loopback \\
    --passphrase '{passphrase}' -c -o {secret_archive}
```

Sur `web`, la ligne à ajouter avec `crontab -e`, dans un shell root aussi (la crontab de root) :

```
0 {hour} * * * {script}
```
""",
    """
**Solution.** In root shells:
`tar -czf - -C /srv secret | gpg --batch --yes --pinentry-mode loopback --passphrase '{passphrase}' -c -o {secret_archive}`;
`crontab -e`: `0 {hour} * * * {script}` (cron itself is not running in these machines: the line is
what is graded).
""": """
**Solution.** Dans des shells root :
`tar -czf - -C /srv secret | gpg --batch --yes --pinentry-mode loopback --passphrase '{passphrase}' -c -o {secret_archive}` ;
`crontab -e` : `0 {hour} * * * {script}` (cron lui-même ne tourne pas dans ces machines : c'est la ligne qui
est évaluée).
""",
    "an encrypted archive the passphrase opens": "une archive chiffrée que la phrase de passe ouvre",
    "the backup every night": "la sauvegarde chaque nuit",
}}
