"""What a run puts in place: the files, each with the part of the site that reads it (the part
is what gets restarted when the file changes)."""
from dataclasses import dataclass, field

#: The parts of the site.
PORTAL, PROXY, AGENT, STACK = 'portal', 'proxy', 'agent', 'stack'


@dataclass
class File:
    content: object                  # text or bytes
    part: str
    mode: int = 0o644
    owner: str = 'root'
    group: str = 'root'


@dataclass
class Plan:
    directories: list = field(default_factory=list)      # (path, mode, owner, group), parents first
    files: dict = field(default_factory=dict)            # path -> File
    links: dict = field(default_factory=dict)            # link -> (target, part)
    removals: dict = field(default_factory=dict)         # path -> part

    def add(self, other: 'Plan'):
        self.directories.extend(other.directories)
        self.files.update(other.files)
        self.links.update(other.links)
        self.removals.update(other.removals)
