"""Debian packages built inside the machines of a lab, a signed flat APT repository, and the parsers of
dpkg / apt outputs (the packages lab, ``lab/sre/_DRAFT_misc/linux-packages.py``).

State side: :class:`DebPackage` describes a small ``Architecture: all`` package (files, dependencies,
conffiles, executables); :func:`package_entries` gives its build tree as entries of
``sysadmin.install_tree`` and :func:`build_cmd` the ``dpkg-deb --build`` command; :func:`repository_cmds`
generates a signing key on the machine (ed25519, no passphrase, in its own ``GNUPGHOME``), the
``Packages`` / ``Release`` / ``InRelease`` files of a flat repository (``apt-ftparchive``) and exports
the public key next to it.

Grade side: :func:`dpkg_query_cmd` → :func:`parse_dpkg_query` (version and status of packages, a package
dpkg does not know being absent); :func:`parse_apt_marks` (``apt-mark showauto`` / ``showhold``);
:func:`parse_sources` (the APT sources of a machine, one-line and deb822, with their options).
"""

import re
import shlex
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from sysadmin import tree_entry

REPO_GNUPGHOME = "/root/.sre-repo-gnupg"
REPO_KEY_UID = "Corp Repository <repo@corp.example>"


@dataclass(frozen=True)
class DebPackage:
    name: str
    version: str
    files: Dict[str, str] = field(default_factory=dict)   # absolute path -> content
    depends: Tuple[str, ...] = ()
    description: str = "a package of the company"
    conffiles: Tuple[str, ...] = ()                      # paths of files that are conffiles
    executables: Tuple[str, ...] = ()                    # paths installed with mode 755
    section: str = "misc"

    @property
    def filename(self) -> str:
        return f"{self.name}_{self.version}_all.deb"

    @property
    def build_dir(self) -> str:
        return f"{self.name}_{self.version}"

    def control(self) -> str:
        lines = [f"Package: {self.name}", f"Version: {self.version}", f"Section: {self.section}", "Priority: optional",
                 "Architecture: all", "Maintainer: IT department <it@corp.example>"]
        if self.depends:
            lines.append("Depends: " + ", ".join(self.depends))
        lines.append(f"Description: {self.description}")
        return "\n".join(lines) + "\n"


def package_entries(pkg: DebPackage, build_root: str) -> list:
    """The build tree of *pkg* under ``build_root/name_version`` (``DEBIAN/control``, ``DEBIAN/conffiles``
    and the files), as entries of ``sysadmin.install_tree``."""
    root = f"{build_root.rstrip('/')}/{pkg.build_dir}"
    entries = [tree_entry(f"{root}/DEBIAN", "dir", mode=0o755),
               tree_entry(f"{root}/DEBIAN/control", content=pkg.control(), mode=0o644)]
    if pkg.conffiles:
        entries.append(tree_entry(f"{root}/DEBIAN/conffiles", content="".join(f"{c}\n" for c in pkg.conffiles),
                                  mode=0o644))
    for path, content in pkg.files.items():
        entries.append(tree_entry(f"{root}{path}", content=content, mode=0o755 if path in pkg.executables else 0o644))
    return entries


def build_cmd(pkg: DebPackage, build_root: str, out_dir: str) -> str:
    return (f"mkdir -p {shlex.quote(out_dir)} && dpkg-deb --build --root-owner-group "
            f"{shlex.quote(build_root.rstrip('/') + '/' + pkg.build_dir)} {shlex.quote(out_dir + '/' + pkg.filename)} "
            f">/dev/null")


def repository_cmds(repo_dir: str, key_file: str, origin: str = "Corp") -> List[str]:
    """The commands (in order, one step) that make *repo_dir* a signed flat repository: the key generated
    once, the indexes, ``InRelease`` + ``Release.gpg``, the public key exported to *key_file*."""
    gpg = f"GNUPGHOME={REPO_GNUPGHOME} gpg --batch --yes --pinentry-mode loopback --passphrase ''"
    d = shlex.quote(repo_dir)
    return [
        f"install -d -m 700 {REPO_GNUPGHOME} && ({gpg} --list-secret-keys | grep -q sec || "
        f"{gpg} --quick-gen-key '{REPO_KEY_UID}' ed25519 sign never) 2>/dev/null",
        f"cd {d} && apt-ftparchive packages . > Packages && gzip -9kf Packages && "
        f"apt-ftparchive -o APT::FTPArchive::Release::Origin={origin} -o APT::FTPArchive::Release::Label={origin} "
        f"release . > Release",
        f"cd {d} && {gpg} --clearsign -o InRelease Release && {gpg} --detach-sign --armor -o Release.gpg Release "
        f"&& {gpg} --armor --export > {shlex.quote(key_file)}",
    ]


# ---------------------------------------------------------------------------
# grade side
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PackageState:
    version: str
    status: str      # dpkg's two letters: "ii" installed, "rc" removed with its conffiles, "hi" held...

    @property
    def installed(self) -> bool:
        return self.status[1:2] == "i"


def dpkg_query_cmd(names: Sequence[str]) -> str:
    """Version and status of each package dpkg knows among *names* (the others print nothing)."""
    quoted = " ".join(shlex.quote(n) for n in names)
    return f"dpkg-query -W -f='${{binary:Package}}\\t${{Version}}\\t${{db:Status-Abbrev}}\\n' {quoted} 2>/dev/null; true"


def parse_dpkg_query(text: Optional[str]) -> Dict[str, PackageState]:
    out = {}
    for line in (text or "").splitlines():
        parts = line.split("\t")
        if len(parts) == 3 and parts[0]:
            name = parts[0].split(":", 1)[0]
            out[name] = PackageState(parts[1], parts[2].strip())
    return out


def parse_apt_marks(text: Optional[str]) -> set:
    """The names of ``apt-mark showauto`` / ``showhold`` (one per line)."""
    return {line.strip().split(":", 1)[0] for line in (text or "").splitlines() if re.fullmatch(r"\S+", line.strip())}


@dataclass(frozen=True)
class AptSource:
    types: Tuple[str, ...]
    uris: Tuple[str, ...]
    suites: Tuple[str, ...]
    options: Dict[str, str]     # lower-case keys: signed-by, trusted, enabled...


def parse_sources(text: Optional[str]) -> List[AptSource]:
    """The sources of the concatenation of APT source files: one-line ``deb [opt=val] uri suite comp`` lines
    and deb822 stanzas (``Types:``, ``URIs:``...); comments ignored."""
    sources = []
    stanza: Dict[str, str] = {}

    def flush():
        if stanza.get("types") and stanza.get("uris"):
            options = {k: v for k, v in stanza.items() if k not in ("types", "uris", "suites", "components")}
            sources.append(AptSource(tuple(stanza["types"].split()), tuple(stanza["uris"].split()),
                                     tuple(stanza.get("suites", "").split()), options))
        stanza.clear()

    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            flush()
            continue
        m = re.match(r"^\s*(deb|deb-src)\s+(\[[^\]]*\]\s+)?(\S+)\s+(\S+)", line)
        if m:
            flush()
            options = {}
            for opt in (m.group(2) or "").strip(" []").split():
                key, _, value = opt.partition("=")
                options[key.lower()] = value
            sources.append(AptSource((m.group(1),), (m.group(3),), (m.group(4),), options))
            continue
        k = re.match(r"^([A-Za-z-]+):\s*(.*)$", line)
        if k:
            stanza[k.group(1).lower()] = k.group(2).strip()
        elif line.startswith((" ", "\t")) and stanza:
            last = list(stanza)[-1]
            stanza[last] += " " + line.strip()
    flush()
    return sources


def is_trusted_without_check(source: AptSource) -> bool:
    return source.options.get("trusted", "").lower() in ("yes", "true", "1")
